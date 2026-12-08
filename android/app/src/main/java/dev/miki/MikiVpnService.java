package dev.miki;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.Intent;
import android.content.pm.ServiceInfo;
import android.net.VpnService;
import android.net.ConnectivityManager;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.LinkProperties;
import android.net.NetworkRequest;
import android.os.Build;
import android.os.Handler;
import android.os.Looper;
import android.os.ParcelFileDescriptor;
import android.system.OsConstants;
import org.json.JSONArray;
import org.json.JSONObject;
import java.util.Set;
import java.util.HashMap;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArraySet;

public final class MikiVpnService extends VpnService {
    static final String CONNECT = "dev.miki.CONNECT";
    static final String DISCONNECT = "dev.miki.DISCONNECT";
    private static final String CHANNEL = "tunnel";
    private static final int NOTIFICATION = 1;
    enum State { DISCONNECTED, CONNECTING, RUNNING, STOPPING }
    static volatile State state = State.DISCONNECTED;
    static volatile String detail = "Ready when you are";
    // The UI and service share a process; observers are attached only while an
    // activity is visible, and are always notified on the main thread.
    static final Set<Runnable> observers = new CopyOnWriteArraySet<>();
    private static volatile long currentSession;

    private final Handler main = new Handler(Looper.getMainLooper());
    private Thread worker;
    private volatile long session;
    private volatile boolean stopping;
    private boolean destroyed;
    private boolean monitoring;
    private ConnectivityManager.NetworkCallback networkCallback;

    @Override public void onCreate() {
        super.onCreate();
        NotificationChannel channel = new NotificationChannel(CHANNEL, "VPN connection",
                NotificationManager.IMPORTANCE_LOW);
        getSystemService(NotificationManager.class).createNotificationChannel(channel);
    }

    @Override public int onStartCommand(Intent intent, int flags, int startId) {
        if (intent == null || !CONNECT.equals(intent.getAction())) {
            requestStop();
            return START_NOT_STICKY;
        }
        if (worker != null || state == State.STOPPING) {
            if (worker == null) stopSelf();
            return START_NOT_STICKY;
        }
        stopping = false;
        session = 0;
        currentSession = 0;
        try {
            if (Build.VERSION.SDK_INT >= 34) {
                startForeground(NOTIFICATION, notification("Starting tunnel…"),
                        ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE);
            } else {
                startForeground(NOTIFICATION, notification("Starting tunnel…"));
            }
            Native.initialize(getApplicationContext());
            session = Native.createSession();
            currentSession = session;
            // Callbacks use the main handler and capture this session. A queued
            // callback from an old registration cannot affect a new tunnel.
            long monitoredSession = session;
            Map<Network, LinkProperties> networks = new HashMap<>();
            networkCallback = new ConnectivityManager.NetworkCallback() {
                private void changed() {
                    Native.networkChanged(monitoredSession, !networks.isEmpty());
                }
                @Override public void onAvailable(Network network) {
                    // Android 8+ follows this with link properties. Publish the
                    // complete state once, avoiding an immediate dial restart.
                    networks.put(network, null);
                }
                @Override public void onLost(Network network) {
                    networks.remove(network); changed();
                }
                @Override public void onLinkPropertiesChanged(Network network, LinkProperties properties) {
                    if (!properties.equals(networks.put(network, properties))) changed();
                }
            };
            getSystemService(ConnectivityManager.class).registerNetworkCallback(
                    new NetworkRequest.Builder().addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                            .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN).build(), networkCallback, main);
            monitoring = true;
            update(State.CONNECTING, "Opening secure transport…");
            worker = new Thread(this::runTunnel, "miki-vpn");
            worker.start();
        } catch (Exception | LinkageError error) {
            worker = null;
            stopMonitoring();
            if (session != 0) Native.releaseSession(session);
            update(State.DISCONNECTED, message(error));
            stopForeground(STOP_FOREGROUND_REMOVE);
            stopSelf();
        }
        return START_NOT_STICKY;
    }

    private void runTunnel() {
        String failure = null;
        try {
            String text = Profile.load(this);
            String key = Profile.keyPath(this);
            JSONObject spec = new JSONObject(Native.prepare(text, key));
            if (stopping) return;
            if (spec.getInt("peers") == 0) throw new IllegalStateException("Add at least one peer before connecting");
            Builder builder = new Builder().setSession("miki")
                    .setMtu(spec.getInt("mtu")).setBlocking(false)
                    // Unconfigured address families must keep bypassing this
                    // split tunnel instead of being blocked by Android.
                    .allowFamily(OsConstants.AF_INET).allowFamily(OsConstants.AF_INET6)
                    // Exclude every Iroh socket, including relay TCP, DNS, and
                    // sockets created later during network changes.
                    .addDisallowedApplication(getPackageName())
                    .setConfigureIntent(openApp());
            if (Build.VERSION.SDK_INT >= 29) builder.setMetered(false);
            addPrefixes(builder, spec.getJSONArray("addresses"), true);
            addPrefixes(builder, spec.getJSONArray("routes"), false);
            if (stopping) return;
            try (ParcelFileDescriptor device = builder.establish()) {
                if (device == null) throw new IllegalStateException("VPN permission was revoked. Connect again to authorize miki.");
                Native.run(session, text, key, device.getFd(), this);
            }
        } catch (Exception | LinkageError error) {
            failure = message(error);
        } finally {
            try { android.util.Log.d("miki", "Tunnel counters: " + Native.stats(session)); }
            catch (Exception | LinkageError ignored) { /* Diagnostics must not prevent cleanup. */ }
            finally { Native.releaseSession(session); }
            String result = failure;
            main.post(() -> {
                worker = null;
                stopMonitoring();
                update(State.DISCONNECTED, stopping || result == null ? "Tunnel stopped" : result);
                stopForeground(STOP_FOREGROUND_REMOVE);
                stopSelf();
            });
        }
    }

    private static void addPrefixes(Builder builder, JSONArray prefixes, boolean address) throws Exception {
        for (int index = 0; index < prefixes.length(); index++) {
            String[] parts = prefixes.getString(index).split("/", 2);
            int length = Integer.parseInt(parts[1]);
            if (address) builder.addAddress(parts[0], length);
            else builder.addRoute(parts[0], length);
        }
    }

    /** Called on the native worker only after the Iroh endpoint has bound. */
    public void onNativeReady() {
        main.post(() -> {
            if (stopping || destroyed || currentSession != session) return;
            update(State.RUNNING, "Tunnel running · peers connect automatically");
            if (Build.VERSION.SDK_INT < 33 || checkSelfPermission(android.Manifest.permission.POST_NOTIFICATIONS)
                    == android.content.pm.PackageManager.PERMISSION_GRANTED) {
                getSystemService(NotificationManager.class).notify(NOTIFICATION, notification("Tunnel running"));
            }
        });
    }

    private void requestStop() {
        stopping = true;
        if (session != 0) Native.stop(session);
        if (worker == null) {
            stopForeground(STOP_FOREGROUND_REMOVE);
            stopSelf();
        } else {
            update(State.STOPPING, "Closing tunnel…");
        }
    }

    @Override public void onRevoke() { main.post(this::requestStop); }

    @Override public void onDestroy() {
        destroyed = true;
        stopMonitoring();
        requestStop();
        super.onDestroy();
    }

    private void stopMonitoring() {
        if (monitoring) {
            getSystemService(ConnectivityManager.class).unregisterNetworkCallback(networkCallback);
            monitoring = false;
        }
    }

    private void update(State next, String text) {
        if (session != currentSession) return;
        detail = text;
        state = next;
        for (Runnable observer : observers) observer.run();
    }

    private PendingIntent openApp() {
        return PendingIntent.getActivity(this, 0, new Intent(this, MainActivity.class),
                PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);
    }

    private Notification notification(String text) {
        PendingIntent stop = PendingIntent.getService(this, 1,
                new Intent(this, MikiVpnService.class).setAction(DISCONNECT),
                PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);
        return new Notification.Builder(this, CHANNEL)
                .setSmallIcon(R.drawable.ic_vpn).setContentTitle("miki")
                .setContentText(text).setContentIntent(openApp()).setOngoing(true)
                .setCategory(Notification.CATEGORY_SERVICE)
                .addAction(new Notification.Action.Builder(null, "Disconnect", stop).build()).build();
    }

    static String message(Throwable error) {
        String message = error.getMessage();
        return message == null ? "Unable to start tunnel" : message;
    }
}
