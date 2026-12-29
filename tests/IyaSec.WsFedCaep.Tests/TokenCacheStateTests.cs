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

    [Fact]
    public void TheSessionIndexIsSealedUnderHashedKeysAndStillFindsEverySession()
    {
        var index = new MemorySessionIndex();
        index.Add(new Session { LocalId = "local-alice-1", Person = "urn:uuid:alice", Email = "Alice@Example.com", IdPSession = "idp-alice-1" });
        index.Add(new Session { LocalId = "local-alice-2", Person = "urn:uuid:alice", Email = "alice@example.com", IdPSession = "idp-alice-2" });
        index.Add(new Session { LocalId = "local-bob", Person = "urn:uuid:bob", Email = "bob@example.com", IdPSession = "idp-bob" });
        foreach (DictionaryEntry entry in Held(index))
        {
            Assert.DoesNotContain("local", (string)entry.Key);
            foreach (var field in entry.Value!.GetType().GetFields())
            {
                var text = Convert.ToString(field.GetValue(entry.Value)) ?? "";
                Assert.DoesNotContain("alice", text, StringComparison.OrdinalIgnoreCase);
                Assert.DoesNotContain("bob", text);
                Assert.DoesNotContain("idp-", text);
                Assert.DoesNotContain("local-", text);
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
        var body = "wa=wsignin1.0&wresult=" + Uri.EscapeDataString(result);
        var login = rp.HandleReply(new ReplyRequest { Method = "POST", Url = "/wsfed", Body = body }, null);
        var key = Assert.Single(store.Seen);
        Assert.DoesNotContain(login.AssertionId, key);
        Assert.Equal(TokenCacheSlots.Sha256(login.Issuer + " " + login.AssertionId), key);
        var again = Assert.Throws<WsFedException>(() => rp.HandleReply(new ReplyRequest { Method = "POST", Url = "/wsfed", Body = body }, null));
        Assert.Equal("replay", again.Code);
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
