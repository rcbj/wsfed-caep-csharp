// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

using System.Collections;
using System.Reflection;
using IyaSec.WsFed;
using Xunit;

namespace IyaSec.WsFed.Tests;

/// <summary>
/// The relying party's own state (docs/token-cache.md): the session index sealed under hashed
/// keys, the replay cache keyed by a hash, the absolute lifetime, redaction. Every option is off
/// and nothing external is needed.
/// </summary>
public class TokenCacheStateTests
{
    static IDictionary Held(MemorySessionIndex index) =>
        (IDictionary)typeof(MemorySessionIndex).GetField("_sessions", BindingFlags.NonPublic | BindingFlags.Instance)!.GetValue(index)!;

    // What the index test stores, each of which must appear nowhere it keeps.
    static readonly string[] Plain =
    {
        "local-alice-1", "local-alice-2", "local-bob", "urn:uuid:alice", "urn:uuid:bob",
        "alice@example.com", "bob@example.com", "idp-alice-1", "idp-alice-2", "idp-bob",
    };

    [Fact]
    public void TheSessionIndexIsSealedUnderHashedKeysAndStillFindsEverySession()
    {
        var index = new MemorySessionIndex();
        index.Add(new Session { LocalId = "local-alice-1", Person = "urn:uuid:alice", Email = "Alice@Example.com", IdPSession = "idp-alice-1" });
        index.Add(new Session { LocalId = "local-alice-2", Person = "urn:uuid:alice", Email = "alice@example.com", IdPSession = "idp-alice-2" });
        index.Add(new Session { LocalId = "local-bob", Person = "urn:uuid:bob", Email = "bob@example.com", IdPSession = "idp-bob" });
        foreach (DictionaryEntry entry in Held(index))
        {
            foreach (var plain in Plain) Assert.DoesNotContain(plain, (string)entry.Key, StringComparison.OrdinalIgnoreCase);
            foreach (var field in entry.Value!.GetType().GetFields())
            {
                var text = Convert.ToString(field.GetValue(entry.Value)) ?? "";
                // Each whole identifier stored, never a short piece of one:
                // the hashes and the ciphertext are random base64url, which
                // holds a three-letter run such as "bob" in about one run in
                // three hundred.
                foreach (var plain in Plain)
                    Assert.DoesNotContain(plain, text, StringComparison.OrdinalIgnoreCase);
            }
        }
        Assert.Equal(new[] { "local-alice-1", "local-alice-2" }, index.ByPerson("urn:uuid:alice").OrderBy(x => x, StringComparer.Ordinal));
        Assert.Equal(new[] { "local-alice-1", "local-alice-2" }, index.ByEmail("ALICE@example.com").OrderBy(x => x, StringComparer.Ordinal));
        Assert.Equal(new[] { "local-alice-2" }, index.ByIdPSession("idp-alice-2"));
        Assert.Empty(index.ByPerson("urn:uuid:carol"));
        Assert.True(index.Contains("local-bob"));
        var bob = index.Take("local-bob")!;
        Assert.Equal("urn:uuid:bob", bob.Person);
        Assert.Equal("bob@example.com", bob.Email);
        Assert.Equal("idp-bob", bob.IdPSession);
        Assert.False(index.Contains("local-bob"));
        Assert.Null(index.Take("local-bob"));
        Assert.DoesNotContain("alice", index.ToString());
        Assert.DoesNotContain("bob", bob.ToString());
    }

    [Fact]
    public void ATrackedSessionLivesUntilItsSessionNotOnOrAfterAndNoLongerThanTheCap()
    {
        var index = new MemorySessionIndex(0, new TokenCacheOptions { AbsoluteLifetime = TimeSpan.FromMilliseconds(200) });
        index.Add(new Session { LocalId = "capped", Person = "p" });
        index.Add(new Session { LocalId = "short", Person = "p", ExpiresAt = DateTimeOffset.UtcNow.AddMilliseconds(-1) });
        Assert.True(index.Contains("capped"));
        Assert.False(index.Contains("short"));
        Thread.Sleep(300);
        Assert.False(index.Contains("capped"));
        Assert.Empty(index.ByPerson("p"));
        var uncapped = new MemorySessionIndex(0, new TokenCacheOptions { AbsoluteLifetime = TimeSpan.Zero });
        uncapped.Add(new Session { LocalId = "kept", Person = "p" });
        Assert.True(uncapped.Contains("kept"));
    }

    sealed class Recording : IReplayCache
    {
        public readonly List<string> Seen = new();
        readonly MemoryReplayCache inner = new();

        public bool CheckAndRecord(string assertionId, DateTimeOffset expiresAt)
        {
            lock (Seen) Seen.Add(assertionId);
            return inner.CheckAndRecord(assertionId, expiresAt);
        }
    }

    [Fact]
    public void TheReplayCacheIsKeyedByAHashOfTheIssuerAndTheAssertionId()
    {
        var store = new Recording();
        var made = StubIdp.SignedAssertion(new AssertionOptions { NameId = "hashed-user" });
        var result = StubIdp.WResult(new WResultOptions { Token = made.Xml, TokenSet = true });
        var cfg = new Dictionary<string, object?>
        {
            ["realm"] = "https://rp.test/",
            ["replyUrl"] = "https://rp.test/wsfed",
            ["privateKey"] = StubIdp.RpKey,
            ["certificate"] = StubIdp.RpCert,
            ["idpMetadata"] = StubIdp.IdPMetadata(),
            ["allowUnsolicited"] = true,
        };
        var rp = RelyingParty.Create(cfg, Path.GetTempPath(), store);
        rp.LegacyReplayKeys = false;
        var body = "wa=wsignin1.0&wresult=" + Uri.EscapeDataString(result);
        var login = rp.HandleReply(new ReplyRequest { Method = "POST", Url = "/wsfed", Body = body }, null);
        var key = Assert.Single(store.Seen);
        Assert.DoesNotContain(login.AssertionId, key);
        Assert.Equal(TokenCacheSlots.Sha256(login.Issuer + " " + login.AssertionId), key);
        var again = Assert.Throws<WsFedException>(() => rp.HandleReply(new ReplyRequest { Method = "POST", Url = "/wsfed", Body = body }, null));
        Assert.Equal("replay", again.Code);
    }

    [Fact]
    public void DuringARollingUpgradeAnAssertionAnEarlierVersionAcceptedIsStillAReplay()
    {
        var cfg = new Dictionary<string, object?>
        {
            ["realm"] = "https://rp.test/",
            ["replyUrl"] = "https://rp.test/wsfed",
            ["privateKey"] = StubIdp.RpKey,
            ["certificate"] = StubIdp.RpCert,
            ["idpMetadata"] = StubIdp.IdPMetadata(),
            ["allowUnsolicited"] = true,
        };
        // On by default: an assertion that a process of an earlier version
        // accepted (under the raw key) is still a replay, and this version
        // records the raw key too.
        var probe = new Recording();
        var current = RelyingParty.Create(cfg, Path.GetTempPath(), probe);
        Assert.True(current.LegacyReplayKeys);
        var second = StubIdp.WResult(new WResultOptions { Token = StubIdp.SignedAssertion(new AssertionOptions { NameId = "legacy-user" }).Xml, TokenSet = true });
        var secondBody = "wa=wsignin1.0&wresult=" + Uri.EscapeDataString(second);
        var accepted = current.HandleReply(new ReplyRequest { Method = "POST", Url = "/wsfed", Body = secondBody }, null);
        var raw = accepted.Issuer + " " + accepted.AssertionId;
        Assert.Equal(new[] { TokenCacheSlots.Sha256(raw), raw }, probe.Seen);
        var shared = new MemoryReplayCache();
        shared.CheckAndRecord(raw, DateTimeOffset.UtcNow.AddMinutes(10));
        var upgraded = RelyingParty.Create(cfg, Path.GetTempPath(), shared);
        var replayed = Assert.Throws<WsFedException>(() => upgraded.HandleReply(new ReplyRequest { Method = "POST", Url = "/wsfed", Body = secondBody }, null));
        Assert.Equal("replay", replayed.Code);
    }

    [Fact]
    public void ASessionThatExpiresOrIsDroppedLeavesTheStreamAsAnUntrackedOneDoes()
    {
        using var stub = new SsfTests.Stub { PublishSubjects = true };
        var index = new MemorySessionIndex(0, new TokenCacheOptions { AbsoluteLifetime = TimeSpan.FromMilliseconds(300) });
        var receiver = new SignalsReceiver(stub.Url, (_, _) => { }, new ReceiverOptions { PollIntervalMs = 60000, Index = index, Log = new SsfTests.MemLog() });
        receiver.Start();
        try
        {
            receiver.Track("L-erin", SsfTests.LoginOf("erin", "IDP-E"));
            Assert.Contains((true, "urn:uuid:erin"), stub.SubjectCalls);
            Thread.Sleep(400);
            // Contains no longer deletes an expired row: the drop goes
            // through the lookup, which sends Remove Subject.
            Assert.False(receiver.IsTracked("L-erin"));
            Assert.DoesNotContain((false, "urn:uuid:erin"), stub.SubjectCalls);
            Assert.Empty(index.ByPerson("urn:uuid:erin"));
            // Queued, not sent over HTTP on the thread of the lookup: the next
            // poll sends it.
            Assert.DoesNotContain((false, "urn:uuid:erin"), stub.SubjectCalls);
            receiver.PollOnce();
            Assert.Contains((false, "urn:uuid:erin"), stub.SubjectCalls);
            // A later Untrack finds nothing and sends nothing twice.
            receiver.Untrack("L-erin");
            Assert.Single(stub.SubjectCalls, call => call == (false, "urn:uuid:erin"));
        }
        finally
        {
            receiver.Stop();
        }
        // Without a lookup in between, Untrack of an expired row still sends it.
        using var other = new SsfTests.Stub { PublishSubjects = true };
        var late = new MemorySessionIndex(0, new TokenCacheOptions { AbsoluteLifetime = TimeSpan.FromMilliseconds(200) });
        var second = new SignalsReceiver(other.Url, (_, _) => { }, new ReceiverOptions { PollIntervalMs = 60000, Index = late, Log = new SsfTests.MemLog() });
        second.Start();
        try
        {
            second.Track("L-fay", SsfTests.LoginOf("fay", "IDP-F"));
            Thread.Sleep(300);
            Assert.False(second.IsTracked("L-fay"));
            second.Untrack("L-fay");
            Assert.Single(other.SubjectCalls, call => call == (false, "urn:uuid:fay"));
        }
        finally
        {
            second.Stop();
        }
    }

    [Fact]
    public void TheBoundDropsAnExpiredSessionBeforeALiveOne()
    {
        var index = new MemorySessionIndex(2);
        var dropped = new List<string>();
        index.Dropped += session => dropped.Add(session.LocalId);
        index.Add(new Session { LocalId = "live", Person = "p" });
        index.Add(new Session { LocalId = "brief", Person = "q", ExpiresAt = DateTimeOffset.UtcNow.AddMilliseconds(50) });
        Thread.Sleep(100);
        index.Add(new Session { LocalId = "new", Person = "r" });
        Assert.Equal(new[] { "brief" }, dropped);
        Assert.True(index.Contains("live"));
        Assert.True(index.Contains("new"));
    }

    [Fact]
    public void DroppingOneSessionSendsNothingWhileThePersonHasAnother()
    {
        using var stub = new SsfTests.Stub { PublishSubjects = true };
        var index = new MemorySessionIndex();
        var receiver = new SignalsReceiver(stub.Url, (_, _) => { }, new ReceiverOptions { PollIntervalMs = 60000, Index = index, Log = new SsfTests.MemLog() });
        receiver.Start();
        try
        {
            receiver.Track("L-ivy1", SsfTests.LoginOf("ivy", "IDP-I1"), DateTimeOffset.UtcNow.AddMilliseconds(300));
            receiver.Track("L-ivy2", SsfTests.LoginOf("ivy", "IDP-I2"));
            Thread.Sleep(400);
            // L-ivy1 has expired and is dropped at this lookup; L-ivy2 is live.
            Assert.Single(index.ByPerson("urn:uuid:ivy"));
            receiver.PollOnce();
            Assert.DoesNotContain((false, "urn:uuid:ivy"), stub.SubjectCalls);
            receiver.Untrack("L-ivy2");
            Assert.Contains((false, "urn:uuid:ivy"), stub.SubjectCalls);
        }
        finally
        {
            receiver.Stop();
        }
    }

    [Fact]
    public void Concurrency_a_remove_subject_is_never_sent_after_the_add_of_a_live_session()
    {
        using var stub = new SsfTests.Stub { PublishSubjects = true };
        var receiver = new SignalsReceiver(stub.Url, (_, _) => { }, new ReceiverOptions { PollIntervalMs = 60000, Log = new SsfTests.MemLog() });
        receiver.Start();
        try
        {
            for (var round = 0; round < 50; round++)
            {
                var person = "jo" + round;
                receiver.Track("L-" + round + "-1", SsfTests.LoginOf(person, "IDP-J1"));
                using var barrier = new Barrier(2);
                var untrack = new Thread(() =>
                {
                    barrier.SignalAndWait();
                    receiver.Untrack("L-" + round + "-1");
                });
                var track = new Thread(() =>
                {
                    barrier.SignalAndWait();
                    receiver.Track("L-" + round + "-2", SsfTests.LoginOf(person, "IDP-J2"));
                });
                untrack.Start();
                track.Start();
                untrack.Join();
                track.Join();
                List<(bool Add, string Sub)> calls;
                lock (stub.SubjectCalls) calls = stub.SubjectCalls.ToList();
                var last = calls.Last(call => call.Sub == "urn:uuid:" + person);
                Assert.True(last.Add, "round " + round + ": Remove Subject sent after the Add of a live session");
            }
        }
        finally
        {
            receiver.Stop();
        }
    }

    [Fact]
    public void TheBoundDropsTheOldestSessionAddedAndRaisesIt()
    {
        var index = new MemorySessionIndex(2);
        var dropped = new List<string>();
        index.Dropped += session => dropped.Add(session.LocalId);
        index.Add(new Session { LocalId = "a", Person = "p" });
        index.Add(new Session { LocalId = "b", Person = "p" });
        index.Add(new Session { LocalId = "a", Person = "p", Email = "again@example.com" });
        index.Add(new Session { LocalId = "c", Person = "p" });
        Assert.Equal(new[] { "a" }, dropped);
        index.Remove("b");
        index.Add(new Session { LocalId = "d", Person = "p" });
        Assert.Equal(new[] { "a" }, dropped);
        Assert.Equal(new[] { "c", "d" }, index.ByPerson("p"));
    }

    [Fact]
    public void Concurrency_the_session_index_keeps_every_session_added_at_once()
    {
        var index = new MemorySessionIndex();
        const int Threads = 8;
        const int Each = 200;
        using var barrier = new Barrier(Threads);
        var workers = Enumerable.Range(0, Threads).Select(k => new Thread(() =>
        {
            barrier.SignalAndWait();
            for (var i = 0; i < Each; i++)
            {
                var local = "L-" + k + "-" + i;
                index.Add(new Session { LocalId = local, Person = "p" + (k % 2), Email = "e" + k + "@example.com", IdPSession = "S-" + k + "-" + i });
                if (i % 2 == 1) Assert.Equal(local, index.Take(local)!.LocalId);
                if (i % 50 == 0) index.ByPerson("p" + (k % 2));
            }
        })).ToList();
        workers.ForEach(t => t.Start());
        workers.ForEach(t => Assert.True(t.Join(TimeSpan.FromSeconds(60))));
        Assert.Equal(Threads / 2 * Each / 2, index.ByPerson("p0").Count);
        Assert.Equal(Threads / 2 * Each / 2, index.ByPerson("p1").Count);
        for (var k = 0; k < Threads; k++) Assert.Equal(Each / 2, index.ByEmail("e" + k + "@example.com").Count);
        Assert.Equal(new[] { "L-3-4" }, index.ByIdPSession("S-3-4"));
        Assert.Empty(index.ByIdPSession("S-3-5"));
        Assert.Equal(Threads * Each / 2, Held(index).Count);
    }

    [Fact]
    public void AnEventEndsExactlyTheSessionsItNames()
    {
        using var stub = new SsfTests.Stub();
        var ended = new List<string>();
        var receiver = new SignalsReceiver(stub.Url, (ids, _) => { lock (ended) ended.AddRange(ids); }, new ReceiverOptions { PollIntervalMs = 60000, Log = new SsfTests.MemLog() });
        receiver.Start();
        // Start's polling loop runs its first poll on a thread of its own, and
        // a PollOnce made while that poll is in flight waits for it instead of
        // polling again. Stopping waits for the loop, so this test's own polls
        // are the only ones and each sees every SET put before it.
        receiver.Stop();
        try
        {
            receiver.Track("L-a1", SsfTests.LoginOf("alice", "IDP-A1"));
            receiver.Track("L-a2", SsfTests.LoginOf("alice", "IDP-A2"));
            receiver.Track("L-b1", SsfTests.LoginOf("bob", "IDP-B1"));
            stub.Put(Events.Catalog["session_revoked"], SsfTests.Complex(stub.Url, "alice", "IDP-A2"), null, null, "", "");
            receiver.PollOnce();
            Assert.Equal(new[] { "L-a2" }, ended);
            Assert.True(receiver.IsTracked("L-a1"));
            Assert.True(receiver.IsTracked("L-b1"));
            Assert.False(receiver.IsTracked("L-a2"));
            stub.Put(Events.Catalog["account_disabled"], new Dictionary<string, object?> { ["format"] = "iss_sub", ["iss"] = stub.Url, ["sub"] = "urn:uuid:alice" }, null, null, "", "");
            receiver.PollOnce();
            Assert.Equal(new[] { "L-a2", "L-a1" }, ended);
            Assert.True(receiver.IsTracked("L-b1"));
        }
        finally
        {
            receiver.Stop();
        }
    }

    [Fact]
    public void AnAccountWideEventWithASessionInItsSubjectEndsEverySessionOfThePerson()
    {
        using var stub = new SsfTests.Stub();
        var ended = new List<string>();
        var receiver = new SignalsReceiver(stub.Url, (ids, _) => { lock (ended) ended.AddRange(ids); }, new ReceiverOptions { PollIntervalMs = 60000, Log = new SsfTests.MemLog() });
        receiver.Start();
        // Start's polling loop runs its first poll on a thread of its own, and
        // a PollOnce made while that poll is in flight waits for it instead of
        // polling again. Stopping waits for the loop, so this test's own polls
        // are the only ones and each sees every SET put before it.
        receiver.Stop();
        try
        {
            receiver.Track("L-d1", SsfTests.LoginOf("dora", "IDP-D1"));
            receiver.Track("L-d2", SsfTests.LoginOf("dora", "IDP-D2"));
            receiver.Track("L-e1", SsfTests.LoginOf("eve", "IDP-E1"));
            // session-revoked narrows to the session it names...
            stub.Put(Events.Catalog["session_revoked"], SsfTests.Complex(stub.Url, "dora", "IDP-D1"), null, null, "", "");
            receiver.PollOnce();
            Assert.Equal(new[] { "L-d1" }, ended);
            // Acknowledged, so it is not delivered again.
            receiver.PollOnce();
            receiver.Track("L-d1", SsfTests.LoginOf("dora", "IDP-D1"));
            ended.Clear();
            // ...an account-wide event does not, though its subject names one session.
            stub.Put(Events.Catalog["account_disabled"], SsfTests.Complex(stub.Url, "dora", "IDP-D1"), null, null, "", "");
            receiver.PollOnce();
            Assert.Equal(new[] { "L-d1", "L-d2" }, ended.OrderBy(x => x, StringComparer.Ordinal));
            Assert.True(receiver.IsTracked("L-e1"));
        }
        finally
        {
            receiver.Stop();
        }
    }

    [Fact]
    public void TheSessionsEndBeforeTheCallbackAndAThrowingCallbackStillAcknowledges()
    {
        using var stub = new SsfTests.Stub();
        var calls = 0;
        var trackedDuring = true;
        SignalsReceiver? receiver = null;
        receiver = new SignalsReceiver(stub.Url, (_, _) =>
        {
            Interlocked.Increment(ref calls);
            trackedDuring = receiver!.IsTracked("L-f1");
            throw new InvalidOperationException("the application failed");
        }, new ReceiverOptions { PollIntervalMs = 60000, Log = new SsfTests.MemLog() });
        receiver.Start();
        // Start's polling loop runs its first poll on a thread of its own, and
        // a PollOnce made while that poll is in flight waits for it instead of
        // polling again. Stopping waits for the loop, so this test's own polls
        // are the only ones and each sees every SET put before it.
        receiver.Stop();
        try
        {
            receiver.Track("L-f1", SsfTests.LoginOf("fred", "IDP-F1"));
            var fred = new Dictionary<string, object?> { ["format"] = "iss_sub", ["iss"] = stub.Url, ["sub"] = "urn:uuid:fred" };
            stub.Put(Events.Catalog["account_disabled"], fred, null, null, "", "");
            receiver.PollOnce();
            receiver.PollOnce();
            receiver.PollOnce();
            Assert.Equal(1, calls);
            Assert.False(trackedDuring);
            Assert.False(receiver.IsTracked("L-f1"));
        }
        finally
        {
            receiver.Stop();
        }
    }

    [Fact]
    public void AnAccountWideEventNamingABareOpaqueIdEndsThatPersonsSessions()
    {
        using var stub = new SsfTests.Stub();
        var ended = new List<string>();
        var receiver = new SignalsReceiver(stub.Url, (ids, _) => { lock (ended) ended.AddRange(ids); }, new ReceiverOptions { PollIntervalMs = 60000, Log = new SsfTests.MemLog() });
        receiver.Start();
        // Start's polling loop runs its first poll on a thread of its own, and
        // a PollOnce made while that poll is in flight waits for it instead of
        // polling again. Stopping waits for the loop, so this test's own polls
        // are the only ones and each sees every SET put before it.
        receiver.Stop();
        try
        {
            receiver.Track("L-p1", SsfTests.LoginOf("pia", "IDP-P1"));
            receiver.Track("L-p2", SsfTests.LoginOf("pia", "IDP-P2"));
            receiver.Track("L-q1", SsfTests.LoginOf("quinn", "urn:uuid:pia"));
            stub.Put(Events.Catalog["account_disabled"], new Dictionary<string, object?> { ["format"] = "opaque", ["id"] = "urn:uuid:pia" }, null, null, "", "");
            receiver.PollOnce();
            // The person's sessions, and not a session whose provider id is that value.
            Assert.Equal(new[] { "L-p1", "L-p2" }, ended.OrderBy(x => x, StringComparer.Ordinal));
        }
        finally
        {
            receiver.Stop();
        }
    }

    [Fact]
    public void ALateSetKeepsASignInMadeAfterIt()
    {
        using var stub = new SsfTests.Stub();
        var ended = new List<string>();
        var log = new SsfTests.MemLog();
        var receiver = new SignalsReceiver(stub.Url, (ids, _) => { lock (ended) ended.AddRange(ids); }, new ReceiverOptions { PollIntervalMs = 60000, Log = log });
        receiver.Start();
        // Start's polling loop runs its first poll on a thread of its own, and
        // a PollOnce made while that poll is in flight waits for it instead of
        // polling again. Stopping waits for the loop, so this test's own polls
        // are the only ones and each sees every SET put before it.
        receiver.Stop();
        try
        {
            receiver.Track("L-r1", SsfTests.LoginOf("rhea", "IDP-R1"));
            // Issued ten minutes ago and delivered now: the sign-in made since
            // is newer than the event and is kept.
            var tenMinutesAgo = DateTimeOffset.UtcNow.AddMinutes(-10).ToUnixTimeSeconds();
            stub.Put(Events.Catalog["account_disabled"], new Dictionary<string, object?> { ["format"] = "opaque", ["id"] = "urn:uuid:rhea" }, null, null, "", "", tenMinutesAgo);
            receiver.PollOnce();
            Assert.Empty(ended);
            Assert.True(receiver.IsTracked("L-r1"));
            // One line says how many were kept, and names nobody.
            lock (log.Lines)
            {
                var kept = Assert.Single(log.Lines, line => line.Contains("cut-off", StringComparison.Ordinal));
                Assert.Contains("kept 1 session(s)", kept, StringComparison.Ordinal);
                Assert.DoesNotContain("rhea", kept, StringComparison.Ordinal);
                Assert.DoesNotContain("L-r1", kept, StringComparison.Ordinal);
            }
            // A current one ends it.
            stub.Put(Events.Catalog["account_disabled"], new Dictionary<string, object?> { ["format"] = "opaque", ["id"] = "urn:uuid:rhea" }, null, null, "", "");
            receiver.PollOnce();
            Assert.Equal(new[] { "L-r1" }, ended);
        }
        finally
        {
            receiver.Stop();
        }
    }

    [Fact]
    public void ALocalIdReusedForAnotherSignInIsTrackedFromTheReuse()
    {
        using var stub = new SsfTests.Stub();
        var receiver = new SignalsReceiver(stub.Url, (_, _) => { }, new ReceiverOptions { PollIntervalMs = 60000, Log = new SsfTests.MemLog() });
        receiver.Track("L-u1", SsfTests.LoginOf("uma", "IDP-U1"));
        var first = receiver.SessionIndex.TrackedAt("L-u1");
        Thread.Sleep(20);
        // The same sign-in again keeps its first-tracked time.
        receiver.Track("L-u1", SsfTests.LoginOf("uma", "IDP-U1"));
        Assert.Equal(first, receiver.SessionIndex.TrackedAt("L-u1"));
        // Another person, or another IdP session, under the same local id is new.
        receiver.Track("L-u1", SsfTests.LoginOf("vera", "IDP-V1"));
        var second = receiver.SessionIndex.TrackedAt("L-u1");
        Assert.True(second > first);
        Thread.Sleep(20);
        receiver.Track("L-u1", SsfTests.LoginOf("vera", "IDP-V2"));
        Assert.True(receiver.SessionIndex.TrackedAt("L-u1") > second);
    }

    [Fact]
    public void ASetWhoseIatCannotBeReadIsRefusedAsMalformedWithoutAKeyFetch()
    {
        using var stub = new SsfTests.Stub();
        var ended = new List<string>();
        var log = new SsfTests.MemLog();
        var receiver = new SignalsReceiver(stub.Url, (ids, _) => { lock (ended) ended.AddRange(ids); }, new ReceiverOptions { PollIntervalMs = 60000, Log = log });
        receiver.Start();
        // Start's polling loop runs its first poll on a thread of its own, and
        // a PollOnce made while that poll is in flight waits for it instead of
        // polling again. Stopping waits for the loop, so this test's own polls
        // are the only ones and each sees every SET put before it.
        receiver.Stop();
        try
        {
            receiver.Track("L-w1", SsfTests.LoginOf("wren", "IDP-W1"));
            var jti = stub.Put(Events.Catalog["account_disabled"], new Dictionary<string, object?> { ["format"] = "opaque", ["id"] = "urn:uuid:wren" }, null, null, "", "", 1e300);
            var fetches = Volatile.Read(ref stub.JwksFetches);
            receiver.PollOnce();
            receiver.PollOnce();
            Assert.Empty(ended);
            Assert.True(receiver.IsTracked("L-w1"));
            Assert.Equal(fetches, Volatile.Read(ref stub.JwksFetches));
            Dictionary<string, object?> err;
            lock (stub.Errs) err = Assert.IsType<Dictionary<string, object?>>(stub.Errs[jti]);
            Assert.Equal("invalid_request", err["err"]);
            lock (log.Lines) Assert.Contains(log.Lines, line => line.Contains("iat is a number this receiver cannot read", StringComparison.Ordinal));
        }
        finally
        {
            receiver.Stop();
        }
    }

    [Fact]
    public void ASignInReAddedUnderTheSameLocalIdBeforeTheEndIsKept()
    {
        using var stub = new SsfTests.Stub();
        var ended = new List<string>();
        var log = new SsfTests.MemLog();
        var receiver = new SignalsReceiver(stub.Url, (ids, _) => { lock (ended) ended.AddRange(ids); }, new ReceiverOptions { PollIntervalMs = 60000, Log = log });
        receiver.Start();
        // Start's polling loop runs its first poll on a thread of its own, and
        // a PollOnce made while that poll is in flight waits for it instead of
        // polling again. Stopping waits for the loop, so this test's own polls
        // are the only ones and each sees every SET put before it.
        receiver.Stop();
        try
        {
            // Both signed in ten minutes ago; the event was issued five minutes ago.
            var tenMinutesAgo = DateTimeOffset.UtcNow.AddMinutes(-10).ToUnixTimeMilliseconds();
            receiver.SessionIndex.TrackClock = () => tenMinutesAgo;
            receiver.Track("L-x1", SsfTests.LoginOf("xena", "IDP-X1"));
            receiver.Track("L-x2", SsfTests.LoginOf("xena", "IDP-X2"));
            receiver.SessionIndex.TrackClock = null;
            // Signed in now, after the cut-off: left out when the sessions are selected.
            receiver.Track("L-x3", SsfTests.LoginOf("xena", "IDP-X3"));
            // Selected, then signed in again by someone else under the same local id.
            receiver.BeforeEnding = () => receiver.Track("L-x1", SsfTests.LoginOf("yuri", "IDP-Y1"));
            stub.Put(Events.Catalog["account_disabled"], new Dictionary<string, object?> { ["format"] = "opaque", ["id"] = "urn:uuid:xena" }, null, null, "", "", DateTimeOffset.UtcNow.AddMinutes(-5).ToUnixTimeSeconds());
            receiver.PollOnce();
            Assert.Equal(new[] { "L-x2" }, ended);
            Assert.Equal(new[] { "L-x1" }, receiver.SessionIndex.ByPerson("urn:uuid:yuri"));
            // One line for the event: the one left out at selection and the one re-added before the end.
            lock (log.Lines) Assert.Contains("kept 2 session(s)", Assert.Single(log.Lines, line => line.Contains("cut-off", StringComparison.Ordinal)), StringComparison.Ordinal);
        }
        finally
        {
            receiver.Stop();
        }
    }

    [Fact]
    public void ASetWithAFractionalIatIsAccepted()
    {
        using var stub = new SsfTests.Stub();
        var ended = new List<string>();
        var receiver = new SignalsReceiver(stub.Url, (ids, _) => { lock (ended) ended.AddRange(ids); }, new ReceiverOptions { PollIntervalMs = 60000, Log = new SsfTests.MemLog() });
        receiver.Start();
        // Start's polling loop runs its first poll on a thread of its own, and
        // a PollOnce made while that poll is in flight waits for it instead of
        // polling again. Stopping waits for the loop, so this test's own polls
        // are the only ones and each sees every SET put before it.
        receiver.Stop();
        try
        {
            receiver.Track("L-f1", SsfTests.LoginOf("fern", "IDP-F1"));
            var jti = stub.Put(Events.Catalog["account_disabled"], new Dictionary<string, object?> { ["format"] = "opaque", ["id"] = "urn:uuid:fern" }, null, null, "", "", DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() / 1000.0);
            receiver.PollOnce();
            receiver.PollOnce();
            Assert.Equal(new[] { "L-f1" }, ended);
            lock (stub.Acked) Assert.Contains(jti, stub.Acked);
        }
        finally
        {
            receiver.Stop();
        }
    }

    [Fact]
    public void ASetWithAStringIatIsAcceptedAndItsIatCountsAsTheArrival()
    {
        using var stub = new SsfTests.Stub();
        var ended = new List<string>();
        var receiver = new SignalsReceiver(stub.Url, (ids, _) => { lock (ended) ended.AddRange(ids); }, new ReceiverOptions { PollIntervalMs = 60000, Log = new SsfTests.MemLog() });
        receiver.Start();
        // Start's polling loop runs its first poll on a thread of its own, and
        // a PollOnce made while that poll is in flight waits for it instead of
        // polling again. Stopping waits for the loop, so this test's own polls
        // are the only ones and each sees every SET put before it.
        receiver.Stop();
        try
        {
            receiver.Track("L-g1", SsfTests.LoginOf("gale", "IDP-G1"));
            var fetches = Volatile.Read(ref stub.JwksFetches);
            var jti = stub.Put(Events.Catalog["account_disabled"], new Dictionary<string, object?> { ["format"] = "opaque", ["id"] = "urn:uuid:gale" }, null, null, "", "", DateTimeOffset.UtcNow.ToUnixTimeSeconds().ToString(System.Globalization.CultureInfo.InvariantCulture));
            receiver.PollOnce();
            receiver.PollOnce();
            Assert.Equal(fetches, Volatile.Read(ref stub.JwksFetches));
            // The token library reads it, so it is not refused; the cut-off takes
            // the arrival for a non-number, and the session ends.
            Assert.Equal(new[] { "L-g1" }, ended);
            string seen;
            lock (stub.Acked) seen = stub.Acked.Contains(jti) ? "acked" : "errs:" + System.Text.Json.JsonSerializer.Serialize(stub.Errs.GetValueOrDefault(jti));
            Assert.Equal("acked", seen);
        }
        finally
        {
            receiver.Stop();
        }
    }

    [Fact]
    public void TheCutOffIsTheEarlierOfIatAndArrivalPlusAMinute()
    {
        var before = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
        var past = DateTimeOffset.UtcNow.AddMinutes(-10).ToUnixTimeSeconds();
        Assert.Equal(past * 1000 + 60_000, SignalsReceiver.Cutoff(new() { ["iat"] = past }));
        foreach (var odd in new object?[] { null, double.NaN, double.PositiveInfinity, -5L, 1e300, "123", (double)DateTimeOffset.UtcNow.AddDays(1).ToUnixTimeSeconds() })
        {
            var payload = new Dictionary<string, object?>();
            if (odd != null) payload["iat"] = odd;
            Assert.InRange(SignalsReceiver.Cutoff(payload), before + 60_000, DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() + 60_000);
        }
    }

    [Fact]
    public void AnAccountWideEventNamingOnlyAProviderSessionEndsEverySessionOfItsOwner()
    {
        using var stub = new SsfTests.Stub();
        var ended = new List<string>();
        var receiver = new SignalsReceiver(stub.Url, (ids, _) => { lock (ended) ended.AddRange(ids); }, new ReceiverOptions { PollIntervalMs = 60000, Log = new SsfTests.MemLog() });
        receiver.Start();
        // Start's polling loop runs its first poll on a thread of its own, and
        // a PollOnce made while that poll is in flight waits for it instead of
        // polling again. Stopping waits for the loop, so this test's own polls
        // are the only ones and each sees every SET put before it.
        receiver.Stop();
        try
        {
            receiver.Track("L-g1", SsfTests.LoginOf("gil", "IDP-G1"));
            receiver.Track("L-g2", SsfTests.LoginOf("gil", "IDP-G2"));
            receiver.Track("L-h1", SsfTests.LoginOf("hal", "IDP-H1"));
            Dictionary<string, object?> Sid(string id) => new()
            {
                ["format"] = "complex",
                ["session"] = new Dictionary<string, object?> { ["format"] = "opaque", ["id"] = id },
            };
            stub.Put(Events.Catalog["account_disabled"], Sid("IDP-G1"), null, null, "", "");
            receiver.PollOnce();
            Assert.Equal(new[] { "L-g1", "L-g2" }, ended.OrderBy(x => x, StringComparer.Ordinal));
            Assert.True(receiver.IsTracked("L-h1"));
            // A provider session shared by an owner and a sign-in that named
            // nobody: the owner's sessions and the ownerless one all end.
            var nobody = SsfTests.LoginOf("x", "IDP-M");
            nobody.Attributes.Clear();
            receiver.Track("L-m1", SsfTests.LoginOf("hal", "IDP-M"));
            receiver.Track("L-m2", nobody);
            ended.Clear();
            stub.Put(Events.Catalog["account_disabled"], Sid("IDP-M"), null, null, "", "");
            receiver.PollOnce();
            Assert.Equal(new[] { "L-h1", "L-m1", "L-m2" }, ended.OrderBy(x => x, StringComparer.Ordinal));
            // No known owner at all: the provider session's own sessions.
            var alone = SsfTests.LoginOf("x", "IDP-N");
            alone.Attributes.Clear();
            receiver.Track("L-n1", alone);
            receiver.Track("L-o1", SsfTests.LoginOf("ora", "IDP-O1"));
            ended.Clear();
            stub.Put(Events.Catalog["account_disabled"], Sid("IDP-N"), null, null, "", "");
            receiver.PollOnce();
            Assert.Equal(new[] { "L-n1" }, ended);
            Assert.True(receiver.IsTracked("L-o1"));
        }
        finally
        {
            receiver.Stop();
        }
    }

    [Fact]
    public void ASecondCallerDoesNotWaitBehindASubjectCallInFlight()
    {
        using var stub = new SsfTests.Stub { PublishSubjects = true };
        var receiver = new SignalsReceiver(stub.Url, (_, _) => { }, new ReceiverOptions { PollIntervalMs = 60000, Log = new SsfTests.MemLog() });
        receiver.Start();
        stub.SubjectHold.Reset();
        stub.SubjectEntered.Reset();
        try
        {
            var first = new Thread(() => receiver.Track("L-k1", SsfTests.LoginOf("kit", "IDP-K1")));
            first.Start();
            Assert.True(stub.SubjectEntered.Wait(TimeSpan.FromSeconds(30)));
            var second = Task.Run(() => receiver.Track("L-l1", SsfTests.LoginOf("lou", "IDP-L1")));
            Assert.True(second.Wait(TimeSpan.FromSeconds(5)), "Track waited behind another caller's subject call");
            stub.SubjectHold.Set();
            Assert.True(first.Join(TimeSpan.FromSeconds(30)));
            receiver.PollOnce();
            lock (stub.SubjectCalls) Assert.Contains((true, "urn:uuid:lou"), stub.SubjectCalls);
        }
        finally
        {
            stub.SubjectHold.Set();
            receiver.Stop();
        }
    }

    [Fact]
    public void AddKeepsASealedCopyAndLeavesTheCallersSessionAsItWas()
    {
        var index = new MemorySessionIndex();
        var mine = new Session { LocalId = "L-1", Person = "urn:uuid:x", Email = "Mixed@Example.com", IdPSession = "S" };
        index.Add(mine);
        Assert.Equal("Mixed@Example.com", mine.Email);
        mine.Person = "urn:uuid:changed";
        Assert.Equal(new[] { "L-1" }, index.ByPerson("urn:uuid:x"));
        Assert.Empty(index.ByPerson("urn:uuid:changed"));
    }
}
