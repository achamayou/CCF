// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the Apache 2.0 License.
#include "ccf/app_interface.h"
#include "ccf/crypto/ec_key_pair.h"
#include "ccf/kv/map.h"
#include "ccf/kv/set.h"
#include "ccf/kv/unit_value.h"
#include "ccf/kv/value.h"
#include "ccf/service/tables/nodes.h"
#include "crypto/openssl/hash.h"
#include "ds/internal_logger.h"
#include "kv/claims.h"
#include "kv/compacted_version_conflict.h"
#include "kv/kv_serialiser.h"
#include "kv/ledger_chunker.h"
#include "kv/null_encryptor.h"
#include "kv/store.h"
#include "kv/test/null_tx_history.h"
#include "kv/test/stub_consensus.h"

#include <format>

#define DOCTEST_CONFIG_IMPLEMENT
#include <doctest/doctest.h>
#undef FAIL
#include <functional>
#include <limits>
#include <random>
#include <set>
#include <stop_token>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

struct MapTypes
{
  using StringString = ccf::kv::Map<std::string, std::string>;
  using NumNum = ccf::kv::Map<size_t, size_t>;
  using NumString = ccf::kv::Map<size_t, std::string>;
  using StringNum = ccf::kv::Map<std::string, size_t>;
  using UntypedMap = ccf::kv::untyped::Map;
};

TEST_CASE("Map name parsing")
{
  using SD = ccf::kv::SecurityDomain;
  using AC = ccf::kv::AccessCategory;

  auto parse = ccf::kv::parse_map_name;
  auto mp = std::make_pair<SD, AC>;

  REQUIRE(parse("foo") == mp(SD::PRIVATE, AC::APPLICATION));
  REQUIRE(parse("public:foo") == mp(SD::PUBLIC, AC::APPLICATION));
  REQUIRE(parse("public:ccf.gov.foo") == mp(SD::PUBLIC, AC::GOVERNANCE));
  REQUIRE(parse("ccf.internal.foo") == mp(SD::PRIVATE, AC::INTERNAL));
  REQUIRE(parse("public:ccf.internal.foo") == mp(SD::PUBLIC, AC::INTERNAL));

  REQUIRE_THROWS(parse("ccf.foo"));
  REQUIRE_THROWS(parse("public:ccf.foo"));

  // Typos may lead to unexpected behaviour!
  REQUIRE(parse("publik:ccf.gov.foo") == mp(SD::PRIVATE, AC::APPLICATION));
  REQUIRE(parse("PUBLIC:ccf.gov.foo") == mp(SD::PRIVATE, AC::APPLICATION));
  REQUIRE(parse("public:Ccf.gov.foo") == mp(SD::PUBLIC, AC::APPLICATION));

  REQUIRE(parse("ccf_foo") == mp(SD::PRIVATE, AC::APPLICATION));
  REQUIRE(parse("public:ccf_foo") == mp(SD::PUBLIC, AC::APPLICATION));
}

#ifndef CCF_USE_RUST_KV
namespace
{
  // A minimal AbstractMap which is not a ccf::kv::untyped::Map, used only to
  // exercise Store::add_dynamic_map's type check. None of the other virtuals
  // are expected to be called in that test.
  class FakeMap : public ccf::kv::AbstractMap
  {
  public:
    explicit FakeMap(const std::string& name_) : ccf::kv::AbstractMap(name_) {}

    std::unique_ptr<ccf::kv::AbstractCommitter> create_committer(
      ccf::kv::AbstractChangeSet*) override
    {
      throw std::logic_error("FakeMap::create_committer not implemented");
    }

    ccf::kv::AbstractStore* get_store() override
    {
      return nullptr;
    }

    void serialise_changes(
      const ccf::kv::AbstractChangeSet*, ccf::kv::KvStoreSerialiser&) override
    {}

    void compact(ccf::kv::Version) override {}

    std::unique_ptr<Snapshot> snapshot(ccf::kv::Version) override
    {
      return nullptr;
    }

    void post_compact() override {}

    void rollback(ccf::kv::Version) override {}

    void lock() override {}

    void unlock() override {}

    ccf::kv::SecurityDomain get_security_domain() override
    {
      return ccf::kv::SecurityDomain::PUBLIC;
    }

    void clear() override {}
  };
}
#endif

TEST_CASE("Store error handling")
{
  ccf::kv::Store kv_store;
  auto encryptor = std::make_shared<ccf::kv::NullTxEncryptor>();
  kv_store.set_encryptor(encryptor);
  MapTypes::StringString map("public:map");

  SUBCASE("Readiness defaults to Ready and can be set/reset")
  {
    REQUIRE(kv_store.get_readiness() == ccf::kv::StoreReadiness::Ready);
    REQUIRE(kv_store.is_ready());

    kv_store.set_readiness(ccf::kv::StoreReadiness::InstallingSnapshot);
    REQUIRE(
      kv_store.get_readiness() == ccf::kv::StoreReadiness::InstallingSnapshot);
    REQUIRE_FALSE(kv_store.is_ready());

    kv_store.set_readiness(ccf::kv::StoreReadiness::Ready);
    REQUIRE(kv_store.is_ready());
  }

#ifndef CCF_USE_RUST_KV
  SUBCASE("add_dynamic_map rejects a map of the wrong type")
  {
    auto fake = std::make_shared<FakeMap>("public:fake");
    REQUIRE_THROWS_WITH_AS(
      kv_store.add_dynamic_map(1, fake),
      "Can't add dynamic map - public:fake is not of expected type",
      std::logic_error);
  }

  SUBCASE("add_dynamic_map rejects a duplicate map name")
  {
    {
      auto tx = kv_store.create_tx();
      tx.rw(map)->put("k", "v");
      REQUIRE(tx.commit() == ccf::kv::CommitResult::SUCCESS);
    }

    auto duplicate =
      std::make_shared<ccf::kv::untyped::Map>(&kv_store, map.get_name());
    REQUIRE_THROWS_WITH_AS(
      kv_store.add_dynamic_map(kv_store.current_version(), duplicate),
      "Can't add dynamic map - already have a map named public:map",
      std::logic_error);
  }
#endif

  SUBCASE("snapshot version must not be earlier than the compacted version")
  {
    {
      auto tx = kv_store.create_tx();
      tx.rw(map)->put("k", "v1");
      REQUIRE(tx.commit() == ccf::kv::CommitResult::SUCCESS);
    }
    const auto v1 = kv_store.current_version();

    {
      auto tx = kv_store.create_tx();
      tx.rw(map)->put("k", "v2");
      REQUIRE(tx.commit() == ccf::kv::CommitResult::SUCCESS);
    }
    kv_store.compact(kv_store.current_version());

    ccf::kv::ScopedStoreMapsLock maps_lock(&kv_store);
    REQUIRE_THROWS_WITH_AS(
      kv_store.snapshot_unsafe_maps(v1),
      doctest::Contains("earlier than last compacted version"),
      std::logic_error);
  }

  SUBCASE("snapshot version must not be later than the current version")
  {
    {
      auto tx = kv_store.create_tx();
      tx.rw(map)->put("k", "v1");
      REQUIRE(tx.commit() == ccf::kv::CommitResult::SUCCESS);
    }

    ccf::kv::ScopedStoreMapsLock maps_lock(&kv_store);
    REQUIRE_THROWS_WITH_AS(
      kv_store.snapshot_unsafe_maps(kv_store.current_version() + 100),
      doctest::Contains("later than current version"),
      std::logic_error);
  }

  SUBCASE("rollback rejects a target earlier than the compacted version")
  {
    {
      auto tx = kv_store.create_tx();
      tx.rw(map)->put("k", "v1");
      REQUIRE(tx.commit() == ccf::kv::CommitResult::SUCCESS);
    }
    kv_store.compact(kv_store.current_version());

    REQUIRE_THROWS_WITH_AS(
      kv_store.rollback({kv_store.commit_view(), 0}, kv_store.commit_view()),
      "Attempting rollback to 0, earlier than commit version 1",
      std::logic_error);
  }

  SUBCASE("initialise_term cannot be called twice")
  {
    kv_store.initialise_term(2);
    REQUIRE_THROWS_WITH_AS(
      kv_store.initialise_term(3),
      "term_of_next_version is already initialised",
      std::logic_error);
  }

  SUBCASE("start_map rejects a private map without an encryptor")
  {
    ccf::kv::RawKvStoreSerialiser serialiser(
      nullptr, ccf::TxID{0, 1}, ccf::kv::EntryType::WriteSet, 0);
    REQUIRE_THROWS_WITH_AS(
      serialiser.start_map("a_private_map", ccf::kv::SecurityDomain::PRIVATE),
      "Private map a_private_map cannot be serialised without an encryptor",
      ccf::kv::KvSerialiserException);
  }
}

std::string rand_string(size_t i)
{
  return std::format("{}: {}", i, rand());
}

#ifndef CCF_USE_RUST_KV
TEST_CASE("Store version wraps to 0 past INT64_MAX")
{
  ccf::kv::Store kv_store;
  auto encryptor = std::make_shared<ccf::kv::NullTxEncryptor>();
  kv_store.set_encryptor(encryptor);
  kv_store.initialise_term(2);

  constexpr auto max_signed_version =
    static_cast<ccf::kv::Version>(std::numeric_limits<int64_t>::max());
  ccf::kv::StoreSnapshot snapshot(max_signed_version);
  auto serialised = snapshot.serialise(encryptor);
  ccf::kv::ConsensusHookPtrs hooks;
  REQUIRE(
    kv_store.deserialise_snapshot(
      serialised.data(), serialised.size(), hooks) ==
    ccf::kv::ApplyResult::PASS);
  REQUIRE(kv_store.current_version() == max_signed_version);

  const auto wrapped_txid = kv_store.next_txid();
  REQUIRE(wrapped_txid.view == 2);
  REQUIRE(wrapped_txid.seqno == 0);
  REQUIRE(kv_store.current_version() == 0);

  const auto next_txid = kv_store.next_txid();
  REQUIRE(next_txid.view == 2);
  REQUIRE(next_txid.seqno == 1);
  REQUIRE(kv_store.current_version() == 1);
}
#endif

TEST_CASE("Store::commit edge cases")
{
  class FixedResultPendingTx : public ccf::kv::PendingTx
  {
    ccf::kv::CommitResult result;

  public:
    explicit FixedResultPendingTx(ccf::kv::CommitResult result_) :
      result(result_)
    {}

    ccf::kv::PendingTxInfo call() override
    {
      return {result, {}, ccf::empty_claims(), {}, {}};
    }
  };

  SUBCASE("Out-of-order committable commits do not regress last_committable")
  {
    ccf::kv::Store store;
    store.set_encryptor(std::make_shared<ccf::kv::NullTxEncryptor>());
    auto consensus = std::make_shared<ccf::kv::test::PrimaryStubConsensus>();
    store.set_consensus(consensus);
    store.initialise_term(1);

    const auto txid1 = store.next_txid();
    const auto txid2 = store.next_txid();
    REQUIRE(txid1.seqno == 1);
    REQUIRE(txid2.seqno == 2);

    // Commit seqno 2 first so last_committable advances to 2 while seqno 2
    // waits in pending_txs for seqno 1.
    REQUIRE(
      store.commit(
        txid2,
        std::make_unique<FixedResultPendingTx>(ccf::kv::CommitResult::SUCCESS),
        true) == ccf::kv::CommitResult::SUCCESS);
    REQUIRE(consensus->number_of_replicas() == 0);
    REQUIRE(store.committable_gap() == 0);

    // Committing an earlier committable seqno must not lower last_committable,
    // and should drain both queued entries in order.
    REQUIRE(
      store.commit(
        txid1,
        std::make_unique<FixedResultPendingTx>(ccf::kv::CommitResult::SUCCESS),
        true) == ccf::kv::CommitResult::SUCCESS);
    REQUIRE(consensus->number_of_replicas() == 2);
    REQUIRE(store.committable_gap() == 0);
  }

  SUBCASE("Unexpected non-SUCCESS PendingTx result is handled without aborting")
  {
    ccf::kv::Store store;
    store.set_encryptor(std::make_shared<ccf::kv::NullTxEncryptor>());
    auto consensus = std::make_shared<ccf::kv::test::PrimaryStubConsensus>();
    store.set_consensus(consensus);
    store.initialise_term(1);

    const auto txid = store.next_txid();
    REQUIRE(
      store.commit(
        txid,
        std::make_unique<FixedResultPendingTx>(
          ccf::kv::CommitResult::FAIL_CONFLICT),
        false) == ccf::kv::CommitResult::SUCCESS);
    REQUIRE(consensus->number_of_replicas() == 1);
  }
}

#ifndef CCF_USE_RUST_KV
TEST_CASE("untyped::Map::create_committer rejects unexpected AbstractChangeSet")
{
  class DummyChangeSet : public ccf::kv::AbstractChangeSet
  {
  public:
    [[nodiscard]] bool has_writes() const override
    {
      return false;
    }
  };

  ccf::kv::Store store;
  ccf::kv::untyped::Map map(&store, "public:map");
  DummyChangeSet dummy;

  REQUIRE_THROWS_WITH_AS(
    map.create_committer(&dummy), "Type confusion error", std::logic_error);
}

TEST_CASE("apply_changes ignores new_maps entries absent from changes")
{
  ccf::kv::Store store;
  store.set_encryptor(std::make_shared<ccf::kv::NullTxEncryptor>());

  auto written_map =
    std::make_shared<ccf::kv::untyped::Map>(&store, "public:written");
  auto untracked_map =
    std::make_shared<ccf::kv::untyped::Map>(&store, "public:untracked");

  auto changeset = written_map->create_change_set(0, false);
  REQUIRE(changeset != nullptr);
  const auto key =
    ccf::kv::serialisers::JsonSerialiser<std::string>::to_serialised("k");
  const auto val =
    ccf::kv::serialisers::JsonSerialiser<std::string>::to_serialised("v");
  changeset->writes[key] = val;

  ccf::kv::OrderedChanges changes;
  changes.emplace(
    std::piecewise_construct,
    std::forward_as_tuple("public:written"),
    std::forward_as_tuple(written_map, std::move(changeset)));

  ccf::kv::MapCollection new_maps;
  new_maps["public:written"] = written_map;
  new_maps["public:untracked"] = untracked_map;

  ccf::kv::ConsensusHookPtrs hooks;
  store.lock_map_set();
  const auto committed_v = ccf::kv::apply_changes(
    changes,
    []() -> std::optional<ccf::kv::Version> { return 1; },
    hooks,
    new_maps,
    std::nullopt,
    false);
  store.unlock_map_set();

  REQUIRE(committed_v.has_value());
  REQUIRE(*committed_v == 1);
  REQUIRE(store.get_map(1, "public:written") == written_map);
  REQUIRE(store.get_map(1, "public:untracked") == nullptr);
}
#endif

TEST_CASE("BaseTx internal invariant guards")
{
  class TestBaseTx : public ccf::kv::BaseTx
  {
  public:
    using BaseTx::BaseTx;
    using BaseTx::compacted_version_conflict;
    using BaseTx::get_map_and_change_set_by_name;
    using BaseTx::retain_change_set;
  };

  ccf::kv::Store store;
  store.set_encryptor(std::make_shared<ccf::kv::NullTxEncryptor>());

#ifndef CCF_USE_RUST_KV
  SUBCASE("retain_change_set rejects duplicate map name")
  {
    TestBaseTx tx(&store);
    auto mc = tx.get_map_and_change_set_by_name("public:dup", false);
    auto untyped_map = std::dynamic_pointer_cast<ccf::kv::untyped::Map>(mc.map);
    REQUIRE(untyped_map != nullptr);

    tx.retain_change_set("public:dup", std::move(mc.changeset), mc.map);

    auto duplicate_cs = untyped_map->create_change_set(0, false);
    REQUIRE_THROWS_WITH_AS(
      tx.retain_change_set("public:dup", std::move(duplicate_cs), mc.map),
      "Re-creating change set for map public:dup",
      std::logic_error);
  }

  SUBCASE(
    "get_map_and_change_set_by_name rejects duplicate created map without "
    "handle")
  {
    TestBaseTx tx(&store);
    auto mc = tx.get_map_and_change_set_by_name("public:unretained", false);
    REQUIRE(mc.map != nullptr);

    REQUIRE_THROWS_WITH_AS(
      tx.get_map_and_change_set_by_name("public:unretained", false),
      "Created map without creating handle over it",
      std::logic_error);
  }

  SUBCASE("get_map_and_change_set_by_name rejects non-untyped AbstractMap")
  {
    class WrongMapStore : public ccf::kv::Store
    {
    public:
      std::shared_ptr<ccf::kv::AbstractMap> get_map(
        ccf::kv::Version, const std::string& map_name) override
      {
        return std::make_shared<FakeMap>(map_name);
      }
    };

    WrongMapStore wrong_store;
    ccf::kv::ReadOnlyTx tx(&wrong_store);
    REQUIRE_THROWS_WITH_AS(
      tx.ro<MapTypes::StringString>("public:wrong_type"),
      "Map public:wrong_type has unexpected type",
      std::logic_error);
  }
#endif

  SUBCASE("compacted_version_conflict requires read_txid to be set")
  {
    TestBaseTx tx(&store);
    REQUIRE_THROWS_WITH_AS(
      tx.compacted_version_conflict("public:map"),
      "read_txid should have already been set",
      std::logic_error);
  }
}

int main(int argc, char** argv)
{
  ccf::logger::config::default_init();
  doctest::Context context;
  context.applyCommandLine(argc, argv);
  int res = context.run();
  if (context.shouldExit())
    return res;
  return res;
}
