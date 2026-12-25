#include <gtest/gtest.h>

#include "nix/store/derivations.hh"
#include "nix/store/dummy-store-impl.hh"
#include "nix/store/globals.hh"
#include "nix/store/realisation.hh"
#include "nix/store/store-api.hh"
#include "nix/store/tests/libstore.hh"
#include "nix/util/finally.hh"

namespace nix {

class ResolveDerivedPathTest : public ::testing::Test
{
public:
    static void SetUpTestSuite()
    {
        initLibStore(false);
    }

protected:
    EnableExperimentalFeature caFeature{"ca-derivations"};
    EnableExperimentalFeature dynFeature{"dynamic-derivations"};

    ref<DummyStore> store = [] {
        auto cfg = make_ref<DummyStoreConfig>(StoreReference::Params{});
        cfg->readOnly = false;
        return cfg->openDummyStore();
    }();

    Derivation textDrv(std::string name)
    {
        return Derivation{
            .outputs =
                {{"out",
                  DerivationOutput{DerivationOutput::CAFloating{
                      .method = ContentAddressMethod::Raw::Text,
                      .hashAlgo = HashAlgorithm::SHA256,
                  }}}},
            .platform = "x86_64-linux",
            .builder = "/bin/sh",
            .name = std::move(name),
        };
    }
};

// producer^out is realised but its path, the inner derivation, was garbage collected
TEST_F(ResolveDerivedPathTest, nestedOutputOfCollectedDerivation)
{
    auto producer = store->writeDerivation(textDrv("inner.drv"));
    StorePath inner{"g1w7hy3qg1w7hy3qg1w7hy3qg1w7hy3q-inner.drv"};

    store->registerDrvOutput(Realisation{{.outPath = inner}, DrvOutput{producer, "out"}}, NoCheckSigs);
    ASSERT_FALSE(store->isValidPath(inner));

    auto req = SingleDerivedPath::Built{
        .drvPath = make_ref<SingleDerivedPath>(SingleDerivedPath::Built{
            .drvPath = makeConstantStorePathRef(producer),
            .output = "out",
        }),
        .output = "out",
    };

    EXPECT_THROW(resolveDerivedPath(*store, req), MissingRealisation);
}

// producer^out is realised to an inner drv that was collected/never fetched,
// while inner^out IS present in the build trace; resolving a consumer depending
// on producer^out^out must follow the build trace instead of failing.
TEST_F(ResolveDerivedPathTest, resolvesConsumerThroughAbsentProducedDrvWithBuildTrace)
{
    auto producer = store->writeDerivation(textDrv("inner.drv"));
    StorePath inner{"g1w7hy3qg1w7hy3qg1w7hy3qg1w7hy3q-inner.drv"};
    StorePath innerOut{"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-inner-out"};

    store->registerDrvOutput(Realisation{{.outPath = inner}, DrvOutput{producer, "out"}}, NoCheckSigs);
    store->registerDrvOutput(Realisation{{.outPath = innerOut}, DrvOutput{inner, "out"}}, NoCheckSigs);
    ASSERT_FALSE(store->isValidPath(inner));

    auto innerReq = SingleDerivedPath::Built{
        .drvPath = make_ref<SingleDerivedPath>(SingleDerivedPath::Built{
            .drvPath = makeConstantStorePathRef(producer),
            .output = "out",
        }),
        .output = "out",
    };

    EXPECT_EQ(resolveDerivedPath(*store, innerReq), innerOut);

    // Consumer derivation depending on producer^out^out (dynamic derivation input)
    Derivation consumer = textDrv("consumer.drv");
    consumer.inputs.insert(innerReq);
    auto consumerPath = store->writeDerivation(consumer);

    // Its resolved form has innerOut as an opaque input source
    Derivation consumerResolved = textDrv("consumer.drv");
    consumerResolved.inputs.insert(SingleDerivedPath::Opaque{.path = innerOut});
    auto consumerResolvedPath = computeStorePath(*store, consumerResolved);
    StorePath consumerOut{"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-consumer-out"};

    store->registerDrvOutput(
        Realisation{{.outPath = consumerOut}, DrvOutput{consumerResolvedPath, "out"}}, NoCheckSigs);

    EXPECT_EQ(
        resolveDerivedPath(
            *store,
            SingleDerivedPath::Built{
                .drvPath = makeConstantStorePathRef(consumerPath),
                .output = "out",
            }),
        consumerOut);
}

TEST_F(ResolveDerivedPathTest, queryMissingDynamicDerivation)
{
    Finally restoreUseSubstitutes{[old = settings.getWorkerSettings().useSubstitutes.get()]() {
        settings.getWorkerSettings().useSubstitutes.assign(old);
    }};
    settings.getWorkerSettings().useSubstitutes = false;

    auto producer = store->writeDerivation(textDrv("inner.drv"));
    auto req = DerivedPath::Built{
        .drvPath = make_ref<SingleDerivedPath>(SingleDerivedPath::Built{
            .drvPath = makeConstantStorePathRef(producer),
            .output = "out",
        }),
        .outputs = OutputsSpec::Names{"out"},
    };

    // Unresolved: traverses into the producing derivation.
    {
        auto missing = store->queryMissing({req});
        EXPECT_EQ(missing.willBuild, StorePathSet{producer});
        EXPECT_TRUE(missing.unknown.empty());
    }

    // Produced .drv evicted: traverses producer rather than reporting it unknown.
    {
        StorePath evicted{"g1w7hy3qg1w7hy3qg1w7hy3qg1w7hy3q-inner.drv"};
        store->registerDrvOutput(Realisation{{.outPath = evicted}, DrvOutput{producer, "out"}}, NoCheckSigs);
        ASSERT_FALSE(store->isValidPath(evicted));

        auto missing = store->queryMissing({req});
        EXPECT_EQ(missing.willBuild, StorePathSet{producer});
        EXPECT_TRUE(missing.unknown.empty());
    }

    // Produced .drv present: inspects the inner derivation directly.
    {
        auto producer2 = store->writeDerivation(textDrv("inner2.drv"));
        auto inner = store->writeDerivation(textDrv("inner2-body"));
        store->registerDrvOutput(Realisation{{.outPath = inner}, DrvOutput{producer2, "out"}}, NoCheckSigs);
        ASSERT_TRUE(store->isValidPath(inner));

        auto req2 = DerivedPath::Built{
            .drvPath = make_ref<SingleDerivedPath>(SingleDerivedPath::Built{
                .drvPath = makeConstantStorePathRef(producer2),
                .output = "out",
            }),
            .outputs = OutputsSpec::Names{"out"},
        };

        auto missing = store->queryMissing({req2});
        EXPECT_EQ(missing.willBuild, StorePathSet{inner});
        EXPECT_TRUE(missing.unknown.empty());
    }
}

} // namespace nix
