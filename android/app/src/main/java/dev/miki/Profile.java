package dev.miki;

import android.content.Context;
import android.app.Activity;
import android.os.Handler;
import android.os.Looper;
import android.util.AtomicFile;
import java.io.File;
import java.io.ByteArrayOutputStream;
import java.io.FileOutputStream;
import java.io.FileNotFoundException;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.function.Consumer;
import org.json.JSONObject;

final class Profile {
    static final int MAX_BYTES = 512 * 1024;
    private static final ExecutorService IO = Executors.newSingleThreadExecutor(task -> {
        Thread thread = new Thread(task, "miki-profile");
        thread.setDaemon(true);
        return thread;
    });
    private static final Handler MAIN = new Handler(Looper.getMainLooper());
    private static volatile Prepared cached;
    private static String endpoint;

    interface Work<T> { T run() throws Exception; }

    static <T> void submit(Activity owner, Work<T> work, Consumer<T> success, Consumer<Throwable> failure) {
        IO.execute(() -> {
            try {
                T result = work.run();
                MAIN.post(() -> { if (!owner.isDestroyed() && !owner.isFinishing()) success.accept(result); });
            } catch (Exception | LinkageError error) {
                MAIN.post(() -> { if (!owner.isDestroyed() && !owner.isFinishing()) failure.accept(error); });
            }
        });
    }

    record Prepared(String endpoint, JSONObject spec, String summary) {}

    static String identity(Context context) {
        if (endpoint == null) {
            Native.initialize(context.getApplicationContext());
            endpoint = Native.identity(keyPath(context));
        }
        return endpoint;
    }

    /** Called on IO. Only a successful profile save invalidates this summary. */
    static Prepared prepare(Context context) throws Exception {
        Prepared result = cached;
        if (result != null) return result;
        String endpoint = identity(context);
        JSONObject spec = new JSONObject(Native.prepare(load(context), keyPath(context)));
        org.json.JSONArray addresses = spec.getJSONArray("addresses");
        java.util.List<String> lines = new java.util.ArrayList<>();
        for (int index = 0; index < addresses.length(); index++) lines.add(addresses.getString(index));
        result = new Prepared(endpoint, spec, String.join(" · ", lines) + "\n"
                + spec.getInt("peers") + " peer(s) · MTU " + spec.getInt("mtu"));
        cached = result;
        return result;
    }

    static String keyPath(Context context) {
        return new File(context.getNoBackupFilesDir(), "miki.key").getAbsolutePath();
    }

    private static AtomicFile file(Context context) {
        return new AtomicFile(new File(context.getNoBackupFilesDir(), "miki.toml"));
    }

    static String load(Context context) throws IOException {
        AtomicFile file = file(context);
        // openRead also recovers an interrupted AtomicFile write.
        try (InputStream input = file.openRead()) { return read(input); }
        catch (FileNotFoundException error) {
            if (!file.getBaseFile().exists()) return DEFAULT;
            throw error;
        }
    }

    static String read(InputStream input) throws IOException {
        if (input == null) throw new IOException("Unable to open this document");
        ByteArrayOutputStream data = new ByteArrayOutputStream();
        byte[] buffer = new byte[8192];
        int count;
        while ((count = input.read(buffer)) != -1) {
            if (data.size() + count > MAX_BYTES) throw new IOException("Configuration exceeds 512 KiB");
            data.write(buffer, 0, count);
        }
        return new String(data.toByteArray(), StandardCharsets.UTF_8);
    }

    static void save(Context context, String text) throws IOException {
        byte[] data = text.getBytes(StandardCharsets.UTF_8);
        if (data.length > MAX_BYTES) throw new IOException("Configuration exceeds 512 KiB");
        AtomicFile file = file(context);
        FileOutputStream output = null;
        try {
            output = file.startWrite();
            output.write(data);
            file.finishWrite(output);
            cached = null;
        } catch (IOException error) {
            if (output != null) file.failWrite(output);
            throw error;
        }
    }

    static final String DEFAULT = """
            # This phone has its own private identity.
            # Copy its public endpoint ID to your other nodes.
            secret_key_file = "miki.key"
            relay.mode = "default"

            [interface]
            name = "miki0"
            addresses = ["10.42.0.3/32", "fd42::3/128"]
            mtu = 1500
            dynamic_mtu = false
            manage_routes = true

            [transport]
            # socks_proxy = "socks5h://127.0.0.1:1080"

            # Add your desktop's PUBLIC endpoint ID:
            # [[peers]]
            # name = "desktop"
            # endpoint_id = "REPLACE_WITH_DESKTOP_ID"
            # allowed_ips = ["10.42.0.1/32", "fd42::1/128"]
            # connect = "active"
            """;

    private Profile() {}
}
