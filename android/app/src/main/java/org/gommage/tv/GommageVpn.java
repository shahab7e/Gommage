package org.gommage.tv;

import android.content.ComponentName;
import android.content.Intent;
import android.content.ServiceConnection;
import android.content.SharedPreferences;
import android.net.VpnService;
import android.os.Build;
import android.os.IBinder;
import android.os.ParcelFileDescriptor;

import net.freehaven.tor.control.TorControlConnection;

import org.torproject.jni.TorService;

import java.io.File;
import java.io.FileOutputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Date;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import IPtProxy.Controller;
import IPtProxy.IPtProxy;
import IPtProxy.OnTransportEvents;
import hev.htproxy.TProxyService;

/** Whole-device VPN: Tor (via bridges) behind a tun interface, like the desktop app's whole-system mode. */
public class GommageVpn extends VpnService {
    static final String STOP = "org.gommage.tv.STOP";
    static final int SOCKS = 19050; // not 9050, so Orbot or another Tor app can run alongside
    static final String[] TRANSPORTS = {IPtProxy.Obfs4, IPtProxy.Webtunnel, IPtProxy.Snowflake};

    // State the activity reads; one VPN per process, so static is enough
    static volatile boolean running, connected, failed;
    static volatile long since; // when the tunnel came up, for the timer
    static volatile String status = "Not connected";
    static volatile Runnable onChange;
    static final List<String> log = Collections.synchronizedList(new ArrayList<>());
    private static volatile TorControlConnection ctl;
    // The app is outside its own VPN, so its own requests ask Tor directly. Tor's HTTP CONNECT port, not SOCKS:
    // Android's HttpURLConnection looks names up on the device even through a SOCKS proxy (poisoned DNS, and a leak)
    static final java.net.Proxy TOR = new java.net.Proxy(java.net.Proxy.Type.HTTP, new java.net.InetSocketAddress("127.0.0.1", SOCKS + 1));
    // Google mode wants an exit whose Google pages load without an error: search is where Google's "unusual traffic"
    // page shows up first, then sign-in, YouTube, Gemini and NotebookLM
    static final String[] GOOGLE = {"https://www.google.com/search?q=weather", "https://accounts.google.com/", "https://www.youtube.com/",
            "https://gemini.google.com/app", "https://notebooklm.google.com/"};
    static volatile boolean busy, pinned; // busy: an exit search or reconnect is under way, so the watchdog waits
    private static volatile String via = "";
    private static SharedPreferences prefs;

    private Thread worker;
    private ParcelFileDescriptor tun;
    private ServiceConnection torConn;
    // One per process, as IPtProxy asks: a second Controller breaks gomobile's refs ("trackGoRef called with Java refnum")
    private static Controller pt;

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        if (intent != null && STOP.equals(intent.getAction())) {
            shutdown();
            stopSelf();
        } else if (!running) {
            running = true;
            failed = false;
            worker = new Thread(this::connect, "gommage-connect");
            worker.start();
        }
        return START_NOT_STICKY;
    }

    @Override
    public void onRevoke() { // another VPN took over, or the user turned us off in Settings
        shutdown();
        stopSelf();
    }

    @Override
    public void onDestroy() {
        shutdown();
        super.onDestroy();
    }

    static void newIdentity() {
        if (busy) return;
        new Thread(() -> {
            if (pinned) { // Google mode: another exit Google accepts, rather than a random one
                googleExit(true);
                return;
            }
            try {
                ctl.signal("NEWNYM");
                note("New identity: new Tor circuits for new connections");
            } catch (Exception e) {
                note("New identity failed: " + e.getMessage());
            }
        }).start();
    }

    private void connect() {
        try {
            prefs = getSharedPreferences("gommage", MODE_PRIVATE);
            set("Starting Tor…");
            if (pt == null) pt = new Controller(getCacheDir().getPath(), false, false, "WARN", new OnTransportEvents() {
                public void connected(String name) { }
                public void error(String name, Exception e) { note(name + ": " + e.getMessage()); }
                public void stopped(String name, Exception e) { }
            });
            Map<String, String> snow = params(firstLine(asset("builtin.txt"), "snowflake"));
            pt.setSnowflakeBrokerUrl(snow.getOrDefault("url", ""));
            pt.setSnowflakeFrontDomains(snow.getOrDefault("fronts", ""));
            pt.setSnowflakeIceServers(snow.getOrDefault("ice", ""));
            StringBuilder torrc = new StringBuilder("SocksPort " + SOCKS + "\nHTTPTunnelPort " + (SOCKS + 1)
                    + "\nDisableNetwork 1\nAvoidDiskWrites 1\n");
            for (String t : TRANSPORTS) {
                pt.start(t, "");
                torrc.append("ClientTransportPlugin ").append(t).append(" socks5 127.0.0.1:").append(pt.port(t)).append('\n');
            }
            String cc = prefs.getString("country", "");
            if (!cc.isEmpty()) torrc.append("ExitNodes {").append(cc).append("}\nStrictNodes 1\n");
            write(TorService.getDefaultsTorrc(this), "");
            write(TorService.getTorrc(this), torrc.toString());
            ctl = bindTor();

            if (!bootstrap()) {
                if (running) fail("Couldn't reach Tor. Add bridges you got from a friend or @GetBridgesBot and try again.");
                return;
            }
            // before the tunnel opens, so no app signs in to Google through an exit Google hasn't accepted
            if (prefs.getBoolean("google", false)) googleExit(false);
            startTunnel();
            since = System.currentTimeMillis();
            connected = true;
            set(connectedStatus());
            watch();
        } catch (InterruptedException e) {
            // stopped
        } catch (Exception e) {
            if (running) fail("Error: " + e.getMessage());
        }
    }

    private static String connectedStatus() {
        return "Connected via " + via + (pinned ? " · Google ✓" : "");
    }

    /**
     * Same order as the desktop app: your bridges and the ones that worked last time, then the public lists,
     * then Tor's built-in bridges. Probing first keeps dead bridges out of Tor's way. True once Tor answers.
     */
    private boolean bootstrap() throws Exception {
        List<String> mine = Bridges.clean(prefs.getString("bridges", "") + "\n" + prefs.getString("lastGood", ""));
        List<String> builtin = Bridges.clean(asset("builtin.txt"));
        String[][] tiers = {{"your bridges"}, {"public lists"}, {"built-in obfs4"}, {"Snowflake"}};
        for (String[] tier : tiers) {
            if (!running) return false;
            String name = tier[0];
            List<String> lines = new ArrayList<>();
            boolean probed = true;
            switch (name) {
                case "your bridges":
                    if (mine.isEmpty()) continue;
                    set("Testing your bridges…");
                    lines = Bridges.fastest(mine, Collections.emptyMap(), 15);
                    for (String l : mine) if (Bridges.target(l) == null) lines.add(l); // snowflake/meek can't be probed
                    break;
                case "public lists":
                    set("Fetching fresh bridges…");
                    Map<String, Integer> pub = Bridges.fetchPublic(GommageVpn::note, null);
                    for (String l : Bridges.clean(prefs.getString("fresh", ""))) pub.merge(l, 1, Integer::sum);
                    for (String l : Bridges.clean(asset("bridges.txt"))) pub.putIfAbsent(l, 1);
                    set("Testing " + pub.size() + " bridges…");
                    lines = Bridges.fastest(new ArrayList<>(pub.keySet()), pub, 15);
                    break;
                case "built-in obfs4":
                    for (String l : builtin) if (l.startsWith("obfs4")) lines.add(l);
                    probed = false;
                    break;
                default:
                    for (String l : builtin) if (l.startsWith("snowflake")) lines.add(l);
                    probed = false;
            }
            note(name + ": " + lines.size() + " bridges");
            if (lines.isEmpty()) continue;
            if (tryBridges(name, lines, name.equals("Snowflake") ? 180 : 100)) {
                if (probed) prefs.edit().putString("lastGood", String.join("\n", lines)).apply();
                via = name;
                return true;
            }
        }
        return false;
    }

    /**
     * Keeps the connection healthy while it's on: a request through Tor every minute; two failures in a row
     * (dead bridge, dead exit, stuck circuits) switch to the fastest bridges that answer now, with the tunnel
     * kept up so nothing leaks around Tor. Every half hour, fresh public lists refill next time's bridges.
     */
    private void watch() throws Exception {
        long refreshed = System.currentTimeMillis() - 28 * 60_000; // first refresh two minutes in
        int fails = 0;
        while (running) {
            Thread.sleep(fails > 0 ? 15_000 : 60_000);
            if (busy) continue;
            fails = alive() ? 0 : fails + 1;
            if (fails == 1) note("health check: no answer through Tor, checking again");
            if (fails >= 2) {
                fails = 0;
                reconnect();
            } else if (System.currentTimeMillis() - refreshed > 30 * 60_000) {
                refreshed = System.currentTimeMillis();
                new Thread(this::refreshBridges, "gommage-refresh").start();
            }
        }
    }

    private void reconnect() throws Exception {
        busy = true;
        connected = false;
        try {
            set("Connection lost, switching to the fastest bridges…");
            unpin(); // the pinned exit may be what died; Google mode picks again below, trying it first
            ctl.setConf(Collections.singletonList("DisableNetwork 1")); // drops the old bridges and circuits
            // ponytail: re-probes every tier, so a bridge that answers TCP but stalls Tor can be picked again
            if (!bootstrap()) {
                if (running) fail("Lost the connection and no bridge answers now. Try again in a while.");
                return;
            }
            if (prefs.getBoolean("google", false)) googleExit(false);
            since = System.currentTimeMillis();
            connected = true;
            set(connectedStatus());
        } finally {
            busy = false;
        }
    }

    /**
     * Public lists fetched through Tor (the direct fetch is often blocked) and probed; the fastest join the public
     * tier of the next connect. lastGood is left alone: those bridges really carried Tor, these only answered a probe.
     */
    private void refreshBridges() {
        try {
            Map<String, Integer> pool = Bridges.fetchPublic(GommageVpn::note, TOR);
            List<String> best = Bridges.fastest(new ArrayList<>(pool.keySet()), pool, 15);
            if (best.isEmpty() || !running) return;
            prefs.edit().putString("fresh", String.join("\n", best)).apply();
            note("bridge refresh: " + best.size() + " fastest of " + pool.size() + " saved for the next connect");
        } catch (Exception e) {
            note("bridge refresh: " + e.getMessage());
        }
    }

    /** True if a request gets through Tor; two sites, so one site's outage doesn't look like a dead connection. */
    static boolean alive() {
        if (exitIp() != null) return true;
        try {
            HttpURLConnection c = open("https://www.gstatic.com/generate_204", 15_000);
            try {
                return c.getResponseCode() == 204;
            } finally {
                c.disconnect();
            }
        } catch (Exception e) {
            return false;
        }
    }

    /** The exit's IP as check.torproject.org sees it, or null if nothing gets through Tor. */
    static String exitIp() {
        try {
            HttpURLConnection c = open("https://check.torproject.org/api/ip", 15_000);
            try {
                Matcher m = Pattern.compile("\"IP\":\"([^\"]+)\"").matcher(Bridges.read(c.getInputStream(), 4096));
                return m.find() ? m.group(1) : "?";
            } finally {
                c.disconnect();
            }
        } catch (Exception e) {
            return null;
        }
    }

    static HttpURLConnection open(String url, int timeoutMs) throws Exception {
        HttpURLConnection c = (HttpURLConnection) new URL(url).openConnection(TOR); // CONNECT host:443, resolved at the exit
        c.setConnectTimeout(timeoutMs);
        c.setReadTimeout(timeoutMs);
        c.setInstanceFollowRedirects(false);
        c.setRequestProperty("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/130 Safari/537.36");
        return c;
    }

    /** True if every GOOGLE site answers through the current exit. */
    static boolean googleOk() {
        for (String url : GOOGLE) {
            try {
                HttpURLConnection c = open(url, 10_000);
                try {
                    if (Bridges.googleBlocked(c.getResponseCode(), c.getHeaderField("Location"))) return false;
                } finally {
                    c.disconnect();
                }
            } catch (Exception e) {
                return false; // too slow or unreachable is no good either
            }
        }
        return true;
    }

    /**
     * Google mode: pins one exit Google accepts and keeps it, so the account sees the same IP every time instead
     * of a new Tor exit every ten minutes, which is what sets off its sign-in checks. Last session's exit is tried
     * first; otherwise the fastest exits (in the chosen country), shuffled so not everyone lands on the same one.
     * fresh: New identity, so skip the current one.
     */
    static synchronized boolean googleExit(boolean fresh) {
        busy = true;
        try {
            String cc = prefs.getString("country", ""), saved = prefs.getString("googleExit", "");
            List<String> pool = new ArrayList<>();
            for (String[] r : Bridges.exits(ctl.getInfo("ns/all")))
                if (cc.isEmpty() || cc.equals(ctl.getInfo("ip-to-country/" + r[1]).trim())) pool.add(r[0]);
            // ponytail: ranked by Tor's bandwidth votes, not a real speed test per exit; add one if pinned exits feel slow
            List<String> picks = new ArrayList<>(pool.subList(0, Math.min(50, pool.size())));
            Collections.shuffle(picks);
            picks.remove(saved);
            if (!fresh && pool.contains(saved)) picks.add(0, saved);
            int tries = Math.min(30, picks.size());
            long end = System.currentTimeMillis() + 3 * 60_000; // the tunnel waits for this, so not forever
            for (int i = 0; i < tries && running && prefs.getBoolean("google", false) // switched off: stop
                    && System.currentTimeMillis() < end; i++) {
                String fp = picks.get(i);
                set("Finding an exit Google accepts… " + (i + 1) + "/" + tries);
                ctl.setConf(java.util.Arrays.asList("ExitNodes $" + fp, "StrictNodes 1")); // Tor drops circuits through other exits
                if (googleOk()) {
                    prefs.edit().putString("googleExit", fp).apply();
                    pinned = true;
                    // apps keep connections open on circuits through the old exit; close them so they come back through this one
                    for (String id : Bridges.staleCircuits(ctl.getInfo("circuit-status"), fp)) ctl.closeCircuit(id, false);
                    note("Google accepts exit $" + fp + (fp.equals(saved) ? " (same as last time)" : "") + ", IP " + exitIp());
                    if (connected) set(connectedStatus());
                    return true;
                }
                note("Google turns away exit $" + fp.substring(0, 8));
            }
            note("No exit Google accepts found in time; using the usual exits");
            unpin();
        } catch (Exception e) {
            note("Google exit: " + e.getMessage());
            try {
                unpin();
            } catch (Exception ignored) {
            }
        } finally {
            busy = false;
        }
        if (connected) set(connectedStatus());
        return false;
    }

    /** Back to the exit country picked in the app. */
    private static void unpin() throws Exception {
        pinned = false;
        String cc = prefs.getString("country", "");
        if (cc.isEmpty()) ctl.resetConf(java.util.Arrays.asList("ExitNodes", "StrictNodes"));
        else ctl.setConf(java.util.Arrays.asList("ExitNodes {" + cc + "}", "StrictNodes 1"));
    }

    /** The Google switch flipped while connected. */
    static void google(boolean on) {
        if (!connected || busy || ctl == null) return;
        new Thread(() -> {
            if (on) googleExit(false);
            else try {
                unpin();
                set(connectedStatus());
            } catch (Exception e) {
                note("Google mode off: " + e.getMessage());
            }
        }).start();
    }

    /** Hands Tor this set of bridges and waits for it to finish bootstrapping. */
    private boolean tryBridges(String name, List<String> lines, int seconds) throws Exception {
        List<String> conf = new ArrayList<>(Collections.singletonList("UseBridges 1"));
        for (String l : lines) conf.add("Bridge " + l);
        conf.add("DisableNetwork 0");
        ctl.setConf(conf);
        Pattern progress = Pattern.compile("PROGRESS=(\\d+)");
        for (long end = System.currentTimeMillis() + seconds * 1000L; running && System.currentTimeMillis() < end; ) {
            Matcher m = progress.matcher(ctl.getInfo("status/bootstrap-phase"));
            int pct = m.find() ? Integer.parseInt(m.group(1)) : 0;
            // 100% can be left over from before a reconnect, so also see a request through Tor
            if (pct >= 100 && alive()) return true;
            set("Connecting via " + name + "… " + pct + "%");
            Thread.sleep(1000);
        }
        if (running) ctl.setConf(Collections.singletonList("DisableNetwork 1"));
        note(name + ": no connection in " + seconds + " s");
        return false;
    }

    private TorControlConnection bindTor() throws Exception {
        TorService[] svc = new TorService[1];
        CountDownLatch bound = new CountDownLatch(1);
        torConn = new ServiceConnection() {
            public void onServiceConnected(ComponentName n, IBinder b) {
                svc[0] = ((TorService.LocalBinder) b).getService();
                bound.countDown();
            }

            public void onServiceDisconnected(ComponentName n) {
                if (running) fail("Tor stopped unexpectedly");
            }
        };
        if (!bindService(new Intent(this, TorService.class), torConn, BIND_AUTO_CREATE))
            throw new IllegalStateException("can't start Tor");
        if (!bound.await(30, TimeUnit.SECONDS)) throw new IllegalStateException("Tor didn't start");
        for (int i = 0; i < 120; i++) {
            TorControlConnection c = svc[0].getTorControlConnection();
            if (c != null) return c;
            Thread.sleep(500);
        }
        throw new IllegalStateException("Tor control port didn't open");
    }

    /** Every app's traffic -> tun -> hev-socks5-tunnel -> Tor's SOCKS port. DNS is mapped to names Tor resolves. */
    private void startTunnel() throws Exception {
        Builder b = new Builder()
                .setSession("Gommage")
                .setMtu(8500)
                .addAddress("198.18.0.1", 32)
                .addRoute("0.0.0.0", 0)
                .addAddress("fc00::1", 128)
                .addRoute("::", 0) // IPv6 goes into the tunnel too, so it can't leak around Tor
                .addDnsServer("198.18.0.2")
                .addDisallowedApplication(getPackageName()); // Tor itself must reach the bridges directly
        if (Build.VERSION.SDK_INT >= 29) b.setMetered(false);
        tun = b.establish();
        if (tun == null) throw new IllegalStateException("VPN permission was withdrawn");
        File conf = new File(getCacheDir(), "tunnel.yml");
        write(conf, "misc:\n  log-level: warn\n  task-stack-size: 81920\n"
                + "tunnel:\n  mtu: 8500\n  ipv4: 198.18.0.1\n  ipv6: 'fc00::1'\n"
                + "socks5:\n  port: " + SOCKS + "\n  address: 127.0.0.1\n  udp: 'udp'\n"
                + "mapdns:\n  address: 198.18.0.2\n  port: 53\n  network: 240.0.0.0\n  netmask: 240.0.0.0\n  cache-size: 10000\n");
        TProxyService.TProxyStartService(conf.getAbsolutePath(), tun.getFd());
    }

    private synchronized void shutdown() {
        if (!running && tun == null && torConn == null) return;
        running = false;
        connected = false;
        pinned = false;
        if (worker != null) worker.interrupt();
        try {
            if (tun != null) {
                TProxyService.TProxyStopService();
                tun.close();
            }
        } catch (Exception ignored) {
        }
        tun = null;
        if (torConn != null) {
            try {
                unbindService(torConn); // unbinding stops Tor
            } catch (Exception ignored) {
            }
            torConn = null;
        }
        ctl = null;
        if (pt != null) for (String t : TRANSPORTS) pt.stop(t);
        set("Not connected");
    }

    private void fail(String msg) {
        note(msg);
        shutdown();
        failed = true;
        status = msg;
        ping();
        stopSelf();
    }

    private String asset(String name) throws Exception {
        return Bridges.read(getAssets().open(name), 1_000_000);
    }

    static String firstLine(String text, String prefix) {
        for (String l : Bridges.clean(text)) if (l.startsWith(prefix)) return l;
        return "";
    }

    /** key=value pairs of a bridge line. */
    static Map<String, String> params(String line) {
        Map<String, String> out = new java.util.HashMap<>();
        for (String w : line.split(" ")) {
            int i = w.indexOf('=');
            if (i > 0) out.put(w.substring(0, i), w.substring(i + 1));
        }
        return out;
    }

    private static void write(File f, String text) throws Exception {
        try (FileOutputStream o = new FileOutputStream(f)) {
            o.write(text.getBytes(StandardCharsets.UTF_8));
        }
    }

    private static void set(String s) {
        status = s;
        note(s);
    }

    static void note(String s) {
        log.add(new SimpleDateFormat("HH:mm:ss", Locale.US).format(new Date()) + "  " + s);
        while (log.size() > 200) log.remove(0);
        ping();
    }

    private static void ping() {
        Runnable r = onChange;
        if (r != null) r.run();
    }
}
