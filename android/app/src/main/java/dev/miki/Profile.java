package dev.miki;

import android.content.Context;
import android.util.AtomicFile;
import java.io.File;
import java.io.ByteArrayOutputStream;
import java.io.FileOutputStream;
import java.io.FileNotFoundException;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;

final class Profile {
    static final int MAX_BYTES = 512 * 1024;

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
