package dev.miki;

import android.Manifest;
import android.app.Activity;
import android.app.AlertDialog;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Intent;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.net.VpnService;
import android.os.Build;
import android.os.Bundle;
import android.view.Gravity;
import android.view.View;
import android.view.WindowInsets;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;

public final class MainActivity extends Activity {
    private static final int VPN_REQUEST = 10;
    private static final int INK = 0xFF183A32;
    private static final int MUTED = 0xFF60756D;
    private static final int GREEN = 0xFF177B68;
    private TextView status, detail, endpoint, configuration;
    private Button connect, editConfiguration;
    private boolean awaitingConsent;
    private boolean available;
    private boolean loading;
    private boolean visible;
    private final Runnable refreshStatus = this::refresh;

    @Override public void onCreate(Bundle savedState) {
        super.onCreate(savedState);
        awaitingConsent = savedState != null && savedState.getBoolean("awaitingConsent");
        ScrollView scroll = new ScrollView(this);
        scroll.setFillViewport(true);
        LinearLayout page = new LinearLayout(this);
        page.setOrientation(LinearLayout.VERTICAL);
        page.setPadding(dp(24), dp(24), dp(24), dp(32));
        scroll.addView(page);
        setContentView(scroll);
        // Target SDK 36 draws edge-to-edge. Keep controls clear of system bars
        // and the keyboard on every supported Android version.
        scroll.setOnApplyWindowInsetsListener((view, insets) -> {
            int top, bottom;
            if (Build.VERSION.SDK_INT >= 30) {
                android.graphics.Insets bars = insets.getInsets(WindowInsets.Type.systemBars()
                        | WindowInsets.Type.displayCutout() | WindowInsets.Type.ime());
                top = bars.top;
                bottom = bars.bottom;
            } else {
                top = insets.getSystemWindowInsetTop();
                bottom = insets.getSystemWindowInsetBottom();
            }
            view.setPadding(0, top, 0, bottom);
            return insets;
        });

        TextView brand = label("miki", 36, INK);
        brand.setTypeface(Typeface.DEFAULT, Typeface.BOLD);
        page.addView(brand);
        page.addView(label("Your devices. One private network.", 16, MUTED));
        space(page, 28);

        LinearLayout card = column();
        card.setPadding(dp(20), dp(20), dp(20), dp(20));
        card.setBackground(background(0xFFE5EFE8, 20));
        status = label("Disconnected", 24, INK);
        status.setTypeface(Typeface.DEFAULT, Typeface.BOLD);
        detail = label("Ready when you are", 14, MUTED);
        card.addView(status);
        space(card, 8);
        card.addView(detail);
        space(card, 16);
        connect = button("Connect", true);
        connect.setOnClickListener(view -> {
            if (MikiVpnService.state == MikiVpnService.State.DISCONNECTED) connect();
            else startService(new Intent(this, MikiVpnService.class).setAction(MikiVpnService.DISCONNECT));
        });
        card.addView(connect);
        page.addView(card);
        space(page, 24);

        page.addView(label("THIS DEVICE", 12, MUTED));
        endpoint = label("Loading identity…", 13, INK);
        endpoint.setTypeface(Typeface.MONOSPACE);
        endpoint.setTextIsSelectable(true);
        endpoint.setPadding(0, dp(8), 0, dp(8));
        page.addView(endpoint);
        Button copy = button("Copy public endpoint ID", false);
        copy.setOnClickListener(view -> {
            getSystemService(ClipboardManager.class).setPrimaryClip(
                    ClipData.newPlainText("miki public endpoint ID", endpoint.getText()));
            Toast.makeText(this, "Public endpoint ID copied", Toast.LENGTH_SHORT).show();
        });
        page.addView(copy);
        space(page, 24);

        page.addView(label("Tunnel configuration", 21, INK));
        configuration = label("", 14, MUTED);
        configuration.setPadding(0, dp(8), 0, dp(12));
        page.addView(configuration);
        editConfiguration = button("Edit configuration", false);
        editConfiguration.setOnClickListener(view -> startActivity(new Intent(this, ConfigEditorActivity.class)));
        page.addView(editConfiguration);
        space(page, 12);
        page.addView(label("Edit addresses, peers and relays in the form, or switch to Raw TOML. Only configured peer routes use the VPN.", 13, MUTED));

        refresh();
    }

    @Override protected void onStart() {
        super.onStart();
        visible = true;
        MikiVpnService.observers.add(refreshStatus);
        updateConfiguration();
        refresh();
    }
    @Override protected void onStop() {
        visible = false;
        MikiVpnService.observers.remove(refreshStatus);
        super.onStop();
    }
    @Override protected void onSaveInstanceState(Bundle out) {
        out.putBoolean("awaitingConsent", awaitingConsent);
        super.onSaveInstanceState(out);
    }

    private void connect() {
        if (loading) return;
        loading = true; refresh();
        Profile.submit(this, () -> Profile.prepare(getApplicationContext()), prepared -> {
            loading = false; refresh();
            if (!visible || MikiVpnService.state != MikiVpnService.State.DISCONNECTED) return;
            if (prepared.spec().optInt("peers") == 0) {
                showError(new IllegalStateException("Open Edit configuration and add a peer with a public endpoint ID and allowed IP prefixes."));
                return;
            }
            try {
                Intent permission = VpnService.prepare(this);
                if (permission != null) {
                    awaitingConsent = true; refresh();
                    startActivityForResult(permission, VPN_REQUEST);
                } else startTunnel();
            } catch (Exception error) { awaitingConsent = false; refresh(); showError(error); }
        }, error -> { loading = false; refresh(); showError(error); });
    }

    private void startTunnel() {
        // Notification denial does not prevent Android's VPN foreground service.
        if (Build.VERSION.SDK_INT >= 33 && checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS)
                != android.content.pm.PackageManager.PERMISSION_GRANTED) {
            requestPermissions(new String[]{Manifest.permission.POST_NOTIFICATIONS}, 12);
        }
        startForegroundService(new Intent(this, MikiVpnService.class).setAction(MikiVpnService.CONNECT));
    }

    @Override protected void onActivityResult(int request, int result, Intent data) {
        super.onActivityResult(request, result, data);
        if (request == VPN_REQUEST) {
            awaitingConsent = false;
            if (result == RESULT_OK) {
                try { startTunnel(); } catch (Exception error) { showError(error); }
            } else Toast.makeText(this, "VPN permission was not granted", Toast.LENGTH_SHORT).show();
            refresh();
        }
    }

    private void updateConfiguration() {
        if (loading) return;
        loading = true; refresh();
        Profile.submit(this, () -> {
            String id = Profile.identity(getApplicationContext());
            try { return Profile.prepare(getApplicationContext()); }
            catch (Exception error) {
                return new Profile.Prepared(id, null, "Open the editor to configure your tunnel.");
            }
        }, prepared -> {
            loading = false; available = true;
            endpoint.setText(prepared.endpoint());
            configuration.setText(prepared.summary());
            refresh();
        }, error -> {
            loading = false;
            available = false;
            configuration.setText("Open the editor to configure your tunnel.");
            refresh(); showError(error);
        });
    }

    private void refresh() {
        MikiVpnService.State state = MikiVpnService.state;
        boolean idle = state == MikiVpnService.State.DISCONNECTED && !awaitingConsent;
        status.setText(switch (state) {
            case DISCONNECTED -> "Disconnected";
            case CONNECTING -> "Connecting…";
            case RUNNING -> "Tunnel running";
            case STOPPING -> "Disconnecting…";
        });
        detail.setText(awaitingConsent ? "Waiting for VPN permission…" : MikiVpnService.detail);
        connect.setText(idle ? "Connect" : state == MikiVpnService.State.STOPPING ? "Disconnecting…" : "Disconnect");
        connect.setEnabled(available && (!loading || !idle) && !awaitingConsent && state != MikiVpnService.State.STOPPING);
        editConfiguration.setEnabled(available && idle && !loading);
    }

    private void showError(Throwable error) {
        new AlertDialog.Builder(this).setTitle("Check configuration")
                .setMessage(MikiVpnService.message(error)).setPositiveButton("OK", null).show();
    }

    private TextView label(String text, int size, int color) {
        TextView view = new TextView(this);
        view.setText(text); view.setTextSize(size); view.setTextColor(color);
        return view;
    }
    private LinearLayout column() {
        LinearLayout layout = new LinearLayout(this);
        layout.setOrientation(LinearLayout.VERTICAL);
        return layout;
    }
    private Button button(String text, boolean primary) {
        Button button = new Button(this);
        button.setText(text); button.setAllCaps(false); button.setTextSize(14);
        button.setTextColor(primary ? Color.WHITE : GREEN);
        if (primary) button.setBackgroundTintList(android.content.res.ColorStateList.valueOf(GREEN));
        button.setMinHeight(dp(48));
        return button;
    }
    private GradientDrawable background(int color, int radius) {
        GradientDrawable drawable = new GradientDrawable();
        drawable.setColor(color); drawable.setCornerRadius(dp(radius));
        return drawable;
    }
    private void space(LinearLayout parent, int size) { parent.addView(new View(this), new LinearLayout.LayoutParams(1, dp(size))); }
    private int dp(int value) { return Math.round(value * getResources().getDisplayMetrics().density); }
}
