// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Reflection;
using System.Text;
using IyaSec.WsFed.Demo;
using Xunit;

namespace IyaSec.WsFed.Tests;

/// <summary>The concurrency tests run on their own, so their load slows no timing test elsewhere.</summary>
[CollectionDefinition("Concurrency", DisableParallelization = true)]
public class ConcurrencyCollection
{
}

/// <summary>
/// The concurrency suite: one relying party, one replay cache, one session
/// index and one receiver shared by many request threads, as a web
/// application shares them. Threads start together (a barrier), and each test
/// repeats enough rounds to catch the race it guards, in a few seconds.
/// </summary>
[Collection("Concurrency")]
public class ConcurrencyTests
{
    const int Users = 8;

    static void Together(int count, Action<int> body)
    {
        using var barrier = new Barrier(count);
        var errors = new List<Exception>();
        var threads = Enumerable.Range(0, count).Select(index => new Thread(() =>
        {
            barrier.SignalAndWait();
            try
            {
                body(index);
            }
            catch (Exception ex)
            {
                lock (errors) errors.Add(ex);
            }
        }) { IsBackground = true }).ToList();
        threads.ForEach(t => t.Start());
        threads.ForEach(t => Assert.True(t.Join(TimeSpan.FromSeconds(60)), "a thread did not finish"));
        Assert.Empty(errors);
    }

    static Dictionary<string, object?> Config() => new()
    {
        ["realm"] = "https://rp.test/",
        ["replyUrl"] = "https://rp.test/wsfed",
        ["privateKey"] = StubIdp.RpKey,
        ["certificate"] = StubIdp.RpCert,
        ["idpMetadata"] = StubIdp.IdPMetadata(),
    };

    static string Form(string user, string wctx)
    {
        var made = StubIdp.SignedAssertion(new AssertionOptions { NameId = user });
        var result = StubIdp.WResult(new WResultOptions { Token = made.Xml, TokenSet = true });
        return "wa=wsignin1.0&wresult=" + Uri.EscapeDataString(result) + "&wctx=" + Uri.EscapeDataString(wctx);
    }

    static Dictionary<string, string> Query(string url) => RelyingParty.FirstMap(new Uri(url).Query.TrimStart('?'));

    static Login SignIn(RelyingParty party, string user, out string body, out string requestId)
    {
        var request = party.Login(null);
        requestId = request.Id;
        body = Form(user, Query(request.Url)["wctx"]);
        return party.HandleReply(new ReplyRequest { Method = "POST", Url = "/wsfed", Body = body }, new[] { request.Id });
    }

    [Fact]
    public void Concurrency_users_sign_in_at_once_and_each_gets_their_own_login()
    {
        var party = RelyingParty.Create(Config(), Path.GetTempPath());
        var index = new MemorySessionIndex();
        for (var round = 0; round < 3; round++)
        {
            var logins = new Login[Users];
            Together(Users, k =>
            {
                logins[k] = SignIn(party, "user-" + round + "-" + k, out _, out _);
                index.Add(MemorySessionIndex.TrackedFrom("L-" + round + "-" + k, logins[k], null, null));
            });
            for (var k = 0; k < Users; k++) Assert.Equal("user-" + round + "-" + k, logins[k].NameId);
            Assert.Equal(Users, logins.Select(login => login.AssertionId).Distinct().Count());
        }
    }

    [Fact]
    public void Concurrency_an_assertion_is_accepted_once()
    {
        var party = RelyingParty.Create(Config(), Path.GetTempPath());
        for (var round = 0; round < 15; round++)
        {
            var request = party.Login(null);
            var body = Form("replayed-user", Query(request.Url)["wctx"]);
            var won = 0;
            var replayed = 0;
            Together(Users, _ =>
            {
                try
                {
                    party.HandleReply(new ReplyRequest { Method = "POST", Url = "/wsfed", Body = body }, new[] { request.Id });
                    Interlocked.Increment(ref won);
                }
                catch (WsFedException ex) when (ex.Code == "replay")
                {
                    Interlocked.Increment(ref replayed);
                }
            });
            Assert.Equal(1, won);
            Assert.Equal(Users - 1, replayed);
        }
    }

    sealed class SharedStore : IReplayCache
    {
        readonly System.Collections.Concurrent.ConcurrentDictionary<string, DateTimeOffset> _seen = new();
        public int Calls;

        public bool CheckAndRecord(string assertionId, DateTimeOffset expiresAt)
        {
            Interlocked.Increment(ref Calls);
            return !_seen.TryAdd(assertionId, expiresAt);
        }
    }

    [Fact]
    public void Concurrency_a_shared_replay_store_is_used_by_two_relying_parties()
    {
        // Two processes behind a load balancer share one store: a response
        // accepted by one is refused by the other.
        var store = new SharedStore();
        var made = StubIdp.SignedAssertion(new AssertionOptions { NameId = "shared-user" });
        var result = StubIdp.WResult(new WResultOptions { Token = made.Xml, TokenSet = true });
        var won = 0;
        var cfg = Config();
        cfg["allowUnsolicited"] = true;
        var first = RelyingParty.Create(cfg, Path.GetTempPath(), store);
        var second = RelyingParty.Create(cfg, Path.GetTempPath(), store);
        var body = "wa=wsignin1.0&wresult=" + Uri.EscapeDataString(result);
        Together(Users, k =>
        {
            try
            {
                (k % 2 == 0 ? first : second).HandleReply(new ReplyRequest { Method = "POST", Url = "/wsfed", Body = body }, null);
                Interlocked.Increment(ref won);
            }
            catch (WsFedException ex) when (ex.Code == "replay")
            {
            }
        });
        Assert.Equal(1, won);
        Assert.Equal(Users, store.Calls);
    }

    [Fact]
    public void Concurrency_the_memory_replay_cache_records_each_id_once()
    {
        var cache = new MemoryReplayCache();
        for (var round = 0; round < 50; round++)
        {
            var fresh = 0;
            Together(Users, _ =>
            {
                if (!cache.CheckAndRecord("id-" + round, DateTimeOffset.UtcNow.AddMinutes(5))) Interlocked.Increment(ref fresh);
            });
            Assert.Equal(1, fresh);
        }
    }

    [Fact]
    public void Concurrency_the_session_index_survives_concurrent_add_remove_find()
    {
        var index = new MemorySessionIndex();
        var lost = 0;
        var until = DateTime.UtcNow.AddMilliseconds(1500);
        Together(Users, k =>
        {
            var i = 0;
            while (DateTime.UtcNow < until)
            {
                if (k % 2 == 0)
                {
                    var mine = "w" + k + "-" + (i % 50);
                    index.Add(new Session { LocalId = mine, Person = "p" + k, Email = "p" + k + "@x.test", IdPSession = "i" + k + "-" + i });
                    if (!index.ByPerson("p" + k).Contains(mine)) Interlocked.Increment(ref lost);
                    if (i % 3 == 0) index.Remove(mine);
                }
                else
                {
                    index.ByPerson("p" + (k - 1));
                    index.ByEmail("P" + (k - 1) + "@x.test");
                    index.ByIdPSession("i0-" + i);
                }
                i++;
            }
        });
        Assert.Equal(0, lost);
    }

    static System.Collections.ICollection Clients() =>
        (System.Collections.ICollection)typeof(RelyingParty).Assembly.GetType("IyaSec.WsFed.HttpSend")!
            .GetField("Clients", BindingFlags.NonPublic | BindingFlags.Static)!.GetValue(null)!;

    [Fact]
    public async Task Concurrency_metadata_is_fetched_through_one_shared_client_and_async()
    {
        var metadata = StubIdp.IdPMetadata();
        var listener = new HttpListener();
        var port = FreePort();
        listener.Prefixes.Add("http://127.0.0.1:" + port + "/");
        listener.Start();
        _ = Task.Run(() =>
        {
            while (listener.IsListening)
            {
                HttpListenerContext ctx;
                try { ctx = listener.GetContext(); }
                catch { return; }
                ThreadPool.QueueUserWorkItem(_ =>
                {
                    var bytes = Encoding.UTF8.GetBytes(metadata);
                    ctx.Response.ContentType = "application/samlmetadata+xml";
                    ctx.Response.ContentLength64 = bytes.Length;
                    ctx.Response.OutputStream.Write(bytes);
                    ctx.Response.Close();
                });
            }
        });
        try
        {
            var cfg = Config();
            cfg["idpMetadata"] = "http://127.0.0.1:" + port + "/metadata";
            var party = RelyingParty.Create(cfg, Path.GetTempPath());
            var before = Clients().Count;
            Together(Users, _ =>
            {
                for (var i = 0; i < 4; i++) party.RefreshMetadata();
            });
            var fetched = await Task.WhenAll(Enumerable.Range(0, Users).Select(_ => party.RefreshMetadataAsync()));
            Assert.All(fetched, meta => Assert.Equal(StubIdp.IdPEntity, meta.EntityId));
            Assert.True(Clients().Count <= Math.Max(before, 1) + 1, "a client per call: " + Clients().Count);
        }
        finally
        {
            listener.Close();
        }
    }

    // ---- Shared Signals ----

    static SignalsReceiver Receiver(SsfTests.Stub stub, EndSessions onEnd, MemorySessionIndex? index = null) =>
        new(stub.Url, onEnd, new ReceiverOptions { PollIntervalMs = 60000, Index = index, Log = new SsfTests.MemLog() });

    [Fact]
    public void Concurrency_a_session_revoked_for_one_user_ends_only_that_users_session()
    {
        using var stub = new SsfTests.Stub();
        var ended = new List<string>();
        var receiver = Receiver(stub, (ids, _) => { lock (ended) ended.AddRange(ids); });
        receiver.Start();
        try
        {
            Together(Users, k =>
            {
                receiver.Track("L-a" + k, SsfTests.LoginOf("alice", "IDP-A" + k));
                receiver.Track("L-b" + k, SsfTests.LoginOf("bob", "IDP-B" + k));
            });
            stub.Put(Events.Catalog["session_revoked"], SsfTests.Complex(stub.Url, "alice", "IDP-A3"), null, null, "", "");
            stub.Put(Events.Catalog["session_revoked"], SsfTests.Complex(stub.Url, "carol", "IDP-NOBODY"), null, null, "", "");
            receiver.PollOnce();
            Assert.Equal(new[] { "L-a3" }, ended);
            Assert.Equal(Users, receiver.SessionIndex.ByPerson("urn:uuid:bob").Count);
        }
        finally
        {
            receiver.Stop();
        }
    }

    [Fact]
    public void Concurrency_track_and_untrack_of_one_person_keep_the_index_and_handlers_register_while_polling()
    {
        using var stub = new SsfTests.Stub();
        var receiver = Receiver(stub, (_, _) => { });
        receiver.Start();
        try
        {
            Together(Users, k =>
            {
                for (var i = 0; i < 40; i++)
                {
                    var local = "T-" + k + "-" + i;
                    receiver.Track(local, SsfTests.LoginOf("dana", "IDP-D" + k + "-" + i));
                    if (i % 2 == 0) receiver.Untrack(local);
                    if (k == 0 && i % 10 == 0) receiver.On("*", _ => { });
                    if (k == 1 && i % 10 == 0) receiver.PollOnce();
                }
            });
            Assert.Equal(Users * 20, receiver.SessionIndex.ByPerson("urn:uuid:dana").Count);
        }
        finally
        {
            receiver.Stop();
        }
    }

    static bool Running(SignalsReceiver receiver) =>
        (bool)typeof(SignalsReceiver).GetField("_running", BindingFlags.NonPublic | BindingFlags.Instance)!.GetValue(receiver)!;

    [Fact]
    public void Concurrency_a_stop_during_start_wins()
    {
        using var stub = new SsfTests.Stub();
        for (var round = 0; round < 3; round++)
        {
            var receiver = Receiver(stub, (_, _) => { });
            using var gate = new ManualResetEventSlim(false);
            stub.DiscoveryEntered.Reset();
            stub.DiscoveryGate = gate;
            var start = Task.Run(receiver.Start);
            Assert.True(stub.DiscoveryEntered.Wait(TimeSpan.FromSeconds(10)), "Start did not reach discovery");
            var stop = Task.Run(receiver.Stop);
            Assert.True(stop.Wait(TimeSpan.FromSeconds(10)), "Stop did not return");
            gate.Set();
            stub.DiscoveryGate = null;
            Assert.True(start.Wait(TimeSpan.FromSeconds(20)));
            Thread.Sleep(50);
            Assert.False(Running(receiver), "a Stop during Start was lost in round " + round);
            receiver.Stop();
        }
    }

    [Fact]
    public void Concurrency_concurrent_starts_and_a_stop_leave_no_polling()
    {
        using var stub = new SsfTests.Stub();
        for (var round = 0; round < 6; round++)
        {
            var receiver = Receiver(stub, (_, _) => { });
            Together(4, k =>
            {
                if (k == 3)
                {
                    Thread.Sleep(round * 3);
                    receiver.Stop();
                }
                else
                {
                    receiver.Start();
                }
            });
            receiver.Stop();
            Assert.False(Running(receiver));
        }
        Assert.Equal(1, stub.Created);
    }

    [Fact]
    public void Concurrency_poll_while_stopping_raises_nothing_unexpected()
    {
        using var stub = new SsfTests.Stub();
        var receiver = Receiver(stub, (_, _) => { });
        receiver.Start();
        var polls = Task.Run(() =>
        {
            for (var i = 0; i < 20; i++)
            {
                try
                {
                    receiver.PollOnce();
                }
                catch (WsFedException)
                {
                }
            }
        });
        Thread.Sleep(20);
        receiver.Stop();
        Assert.True(polls.Wait(TimeSpan.FromSeconds(20)));
        Assert.Null(polls.Exception);
    }

    // ---- The demo ----

    [Fact]
    public void Concurrency_demo_an_unmatched_session_revoked_ends_only_the_named_persons_sessions()
    {
        var sessions = new List<(string, Login)>
        {
            ("L-alice", SsfTests.LoginOf("alice", "assertion-1")),
            ("L-bob", SsfTests.LoginOf("bob", "assertion-2")),
        };
        SignalEvent Revoked(Dictionary<string, string> subject) => new() { Type = Events.Catalog["session_revoked"], Subject = subject };
        Assert.Equal(new[] { "L-alice" }, App.UnmatchedRevocation(Revoked(new() { ["person"] = "urn:uuid:alice", ["idp_session"] = "sign-on-1" }), sessions));
        Assert.Equal(new[] { "L-bob" }, App.UnmatchedRevocation(Revoked(new() { ["email"] = "BOB@example.com" }), sessions));
        Assert.Empty(App.UnmatchedRevocation(Revoked(new() { ["person"] = "urn:uuid:carol" }), sessions));
        Assert.Empty(App.UnmatchedRevocation(Revoked(new()), sessions));
        var matched = Revoked(new() { ["person"] = "urn:uuid:alice" });
        matched.Sessions.Add("L-alice");
        Assert.Empty(App.UnmatchedRevocation(matched, sessions));
    }

    sealed class Site : IDisposable
    {
        readonly HttpListener _listener = new();
        public App App { get; }
        public string Origin { get; }
        public HttpClient Client { get; } = new(new SocketsHttpHandler { AllowAutoRedirect = false, UseCookies = false, UseProxy = false }) { Timeout = TimeSpan.FromSeconds(20) };

        public Site()
        {
            App = new App(RelyingParty.Create(Config(), Path.GetTempPath()), null);
            var port = FreePort();
            Origin = "http://127.0.0.1:" + port;
            _listener.Prefixes.Add(Origin + "/");
            _listener.Start();
            // The demo's own accept loop.
            _ = Task.Factory.StartNew(() => DemoHost.ServeOn(_listener, App), TaskCreationOptions.LongRunning);
        }

        public async Task<HttpResponseMessage> Send(HttpMethod method, string path, string cookie, string? form = null)
        {
            var request = new HttpRequestMessage(method, Origin + path);
            if (cookie != "") request.Headers.TryAddWithoutValidation("cookie", cookie);
            if (form != null) request.Content = new StringContent(form, Encoding.UTF8, "application/x-www-form-urlencoded");
            return await Client.SendAsync(request);
        }

        public void Dispose()
        {
            _listener.Close();
            Client.Dispose();
        }
    }

    static string CookieOf(HttpResponseMessage response, string name, out string attributes)
    {
        attributes = "";
        foreach (var raw in response.Headers.GetValues("Set-Cookie"))
        {
            var pair = raw.Split(';', 2)[0];
            if (pair.StartsWith(name + "=", StringComparison.Ordinal))
            {
                attributes = raw;
                return pair[(name.Length + 1)..];
            }
        }
        return "";
    }

    static async Task<string> SignInThroughTheDemo(Site site, string user)
    {
        using var login = await site.Send(HttpMethod.Get, "/login", "");
        var pending = CookieOf(login, "wsfed_pending", out _);
        var wctx = Query(login.Headers.Location!.ToString())["wctx"];
        using var reply = await site.Send(HttpMethod.Post, "/wsfed", "wsfed_pending=" + pending, Form(user, wctx));
        Assert.Equal(HttpStatusCode.SeeOther, reply.StatusCode);
        var sid = CookieOf(reply, "sid", out var attributes);
        Assert.Matches("Max-Age=\\d+", attributes);
        return sid;
    }

    [Fact]
    public async Task Concurrency_demo_serves_users_in_parallel_and_each_sees_their_own_session()
    {
        using var site = new Site();
        // One request holds a handler: a POST whose body never comes.
        var port = new Uri(site.Origin).Port;
        using var stalled = new TcpClient("127.0.0.1", port);
        var head = "POST /wsfed HTTP/1.1\r\nHost: 127.0.0.1:" + port + "\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 1000\r\n\r\nwa=";
        await stalled.GetStream().WriteAsync(Encoding.ASCII.GetBytes(head));
        await Task.Delay(300);
        var clock = Stopwatch.StartNew();
        using (var health = await site.Send(HttpMethod.Get, "/healthz", ""))
        {
            Assert.Equal(HttpStatusCode.OK, health.StatusCode);
        }
        Assert.True(clock.ElapsedMilliseconds < 5000, "the demo served one request at a time");
        var sids = await Task.WhenAll(Enumerable.Range(0, Users).Select(k => SignInThroughTheDemo(site, "demo-user-" + k)));
        Assert.Equal(Users, sids.Distinct().Count());
        var pages = await Task.WhenAll(Enumerable.Range(0, Users).Select(async k =>
        {
            using var page = await site.Send(HttpMethod.Get, "/", "sid=" + sids[k]);
            return await page.Content.ReadAsStringAsync();
        }));
        for (var k = 0; k < Users; k++)
        {
            Assert.Contains("Signed in as <strong>demo-user-" + k + "</strong>", pages[k]);
            for (var other = 0; other < Users; other++)
                if (other != k) Assert.DoesNotContain("<strong>demo-user-" + other + "</strong>", pages[k]);
        }
        (await site.Send(HttpMethod.Get, "/wsfed?wa=wsignoutcleanup1.0", "sid=" + sids[0])).Dispose();
        using (var gone = await site.Send(HttpMethod.Get, "/", "sid=" + sids[0]))
            Assert.DoesNotContain("demo-user-0", await gone.Content.ReadAsStringAsync());
        using (var kept = await site.Send(HttpMethod.Get, "/", "sid=" + sids[1]))
            Assert.Contains("Signed in as <strong>demo-user-1</strong>", await kept.Content.ReadAsStringAsync());
    }

    [Fact]
    public async Task Concurrency_demo_sessions_expire_and_are_swept()
    {
        using var site = new Site();
        var old = await SignInThroughTheDemo(site, "expiring-user");
        var fresh = await SignInThroughTheDemo(site, "fresh-user");
        // Age the first session past its lifetime, as the clock would.
        var sessions = (System.Collections.IDictionary)typeof(App).GetField("_sessions", BindingFlags.NonPublic | BindingFlags.Instance)!.GetValue(site.App)!;
        var oldId = sessions.Keys.Cast<string>().Single(id => old.StartsWith(id + ".", StringComparison.Ordinal));
        lock (sessions)
        {
            var held = sessions[oldId]!;
            var aged = Activator.CreateInstance(held.GetType(), held.GetType().GetProperty("Login")!.GetValue(held), DateTimeOffset.UtcNow.AddSeconds(-1))!;
            sessions[oldId] = aged;
        }
        using (var page = await site.Send(HttpMethod.Get, "/", "sid=" + old))
            Assert.DoesNotContain("expiring-user", await page.Content.ReadAsStringAsync());
        lock (sessions) Assert.False(sessions.Contains(oldId));
        using (var page = await site.Send(HttpMethod.Get, "/", "sid=" + fresh))
            Assert.Contains("fresh-user", await page.Content.ReadAsStringAsync());
        // A session no one asks for again is swept at the next sign-in.
        var idle = await SignInThroughTheDemo(site, "idle-user");
        var idleId = sessions.Keys.Cast<string>().Single(id => idle.StartsWith(id + ".", StringComparison.Ordinal));
        lock (sessions)
        {
            var held = sessions[idleId]!;
            sessions[idleId] = Activator.CreateInstance(held.GetType(), held.GetType().GetProperty("Login")!.GetValue(held), DateTimeOffset.UtcNow.AddSeconds(-1))!;
        }
        await SignInThroughTheDemo(site, "next-user");
        lock (sessions) Assert.False(sessions.Contains(idleId));
        Assert.True(App.SessionLifetime > TimeSpan.Zero);
    }

    [Fact]
    public void Concurrency_demo_live_events_are_capped()
    {
        var app = new App(RelyingParty.Create(Config(), Path.GetTempPath()), null);
        Together(Users, k =>
        {
            for (var i = 0; i < 100; i++) app.Remember(new SignalEvent { Type = "t", Jti = k + "-" + i });
        });
        var events = (System.Collections.ICollection)typeof(App).GetField("_events", BindingFlags.NonPublic | BindingFlags.Instance)!.GetValue(app)!;
        Assert.Equal(App.MaxLiveEvents, events.Count);
    }

    static int FreePort()
    {
        for (var attempt = 0; attempt < 40; attempt++)
        {
            var tcp = new TcpListener(IPAddress.Loopback, 0);
            tcp.Start();
            var port = ((IPEndPoint)tcp.LocalEndpoint).Port;
            tcp.Stop();
            if (port is not 3000 and not 8081 and not (>= 18481 and <= 18495)) return port;
        }
        throw new InvalidOperationException("no free port");
    }
}
