package dev.miki;

import android.content.Context;
import android.graphics.Color;
import android.text.InputType;
import android.view.View;
import android.widget.ArrayAdapter;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.Spinner;
import android.widget.TextView;
import android.widget.Toast;
import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import static dev.miki.EditorUi.*;

/** Only changed fields are sent to Rust; everything else remains in the TOML. */
final class ConfigForm extends LinearLayout {
    private enum Kind { TEXT, OPTIONAL, LIST, MTU, SECRET }
    private final List<Field> interfaceFields = new ArrayList<>();
    private final List<Field> transportFields = new ArrayList<>();
    private final List<Field> relayFields = new ArrayList<>();
    private final List<Entry> peers = new ArrayList<>(), relays = new ArrayList<>();
    private final JSONArray originalPeers, originalRelays;

    ConfigForm(Context context, JSONObject model, JSONObject restored) throws JSONException {
        super(context);
        setOrientation(VERTICAL);
        setPadding(dp(context, 20), dp(context, 16), dp(context, 20), dp(context, 24));
        setSaveFromParentEnabled(false);
        addView(heading(context, "Interface"));
        TextView help = label(context, "Use a unique address for this device. Enter one address or prefix per line. Advanced settings remain available in Raw TOML.", 14);
        help.setTextColor(MUTED); addView(help); space(this, 12);
        JSONObject iface = object(model, "interface");
        field(this, interfaceFields, "addresses", "Device addresses", Kind.LIST, iface, state(restored, "interface"), new JSONArray());
        field(this, interfaceFields, "mtu", "MTU (1280–9000; fixed on Android)", Kind.MTU, iface, state(restored, "interface"), 1500);
        space(this, 16);
        addView(heading(context, "Transport & relays"));
        JSONObject transport = object(model, "transport");
        field(this, transportFields, "bind", "Bind address (optional, IP:port)", Kind.OPTIONAL, transport, state(restored, "transport"), "");
        field(this, transportFields, "socks_proxy", "SOCKS5 proxy URL (optional)", Kind.OPTIONAL, transport, state(restored, "transport"), "");
        TextView proxyHelp = label(context, "Example: socks5h://127.0.0.1:1080. Optional credentials: socks5h://user:password@host:1080. Proxy mode requires relays and an empty bind address; direct UDP is disabled.", 13);
        proxyHelp.setTextColor(MUTED); addView(proxyHelp); space(this, 12);
        JSONObject relay = object(model, "relay");
        dropdown(this, relayFields, "mode", "Relay mode", relay, state(restored, "relay"),
                transport.optString("relay", "default"), new String[]{"default", "disabled", "custom"});
        field(this, relayFields, "default_token", "Default custom relay token (optional)", Kind.SECRET, relay, state(restored, "relay"), "");

        space(this, 20); addView(heading(context, "Peers"));
        originalPeers = array(model, "peers");
        LinearLayout peerCards = column(); addView(peerCards);
        restoreEntries(peers, peerCards, originalPeers, restored == null ? null : restored.optJSONArray("peers"), true);
        Button addPeer = button(context, "＋ Add peer");
        addPeer.setOnClickListener(view -> addEntry(peers, peerCards, true));
        addView(addPeer);

        space(this, 20); addView(heading(context, "Custom relay servers"));
        TextView relayHelp = label(context, "Used in custom relay mode. Remove custom servers and tokens before choosing default or disabled mode.", 13);
        relayHelp.setTextColor(MUTED); addView(relayHelp);
        originalRelays = array(model, "relays");
        LinearLayout relayCards = column(); addView(relayCards);
        restoreEntries(relays, relayCards, originalRelays, restored == null ? null : restored.optJSONArray("relays"), false);
        Button addRelay = button(context, "＋ Add relay server");
        addRelay.setOnClickListener(view -> addEntry(relays, relayCards, false));
        addView(addRelay);
    }

    private void restoreEntries(List<Entry> entries, LinearLayout parent, JSONArray source, JSONArray restored, boolean peer) throws JSONException {
        int count = restored == null ? source.length() : restored.length();
        if (count > 256) throw new IllegalArgumentException("At most 256 entries can be edited in the form");
        for (int index = 0; index < count; index++) {
            JSONObject snapshot = restored == null ? null : restored.getJSONObject(index);
            Integer original = snapshot == null ? index : snapshot.isNull("_index") ? null : snapshot.getInt("_index");
            JSONObject values = original == null ? new JSONObject() : source.getJSONObject(original);
            Entry entry = new Entry(original, values, snapshot, peer, entries, parent);
            entries.add(entry); parent.addView(entry.card);
        }
    }

    private void addEntry(List<Entry> entries, LinearLayout parent, boolean peer) {
        if (entries.size() >= 256) {
            Toast.makeText(getContext(), "At most 256 entries are supported", Toast.LENGTH_SHORT).show(); return;
        }
        try {
            Entry entry = new Entry(null, new JSONObject(), null, peer, entries, parent);
            entries.add(entry); parent.addView(entry.card);
            entry.fields.get(0).input.requestFocus();
        } catch (JSONException error) { throw new IllegalStateException(error); }
    }

    JSONObject patch() throws JSONException {
        JSONObject patch = new JSONObject();
        section(patch, "interface", interfaceFields, false);
        section(patch, "transport", transportFields, false);
        section(patch, "relay", relayFields, false);
        if (changed(peers, originalPeers.length())) patch.put("peers", entries(peers, false));
        if (changed(relays, originalRelays.length())) patch.put("relays", entries(relays, false));
        return patch;
    }

    JSONObject snapshot() throws JSONException {
        JSONObject snapshot = new JSONObject();
        section(snapshot, "interface", interfaceFields, true);
        section(snapshot, "transport", transportFields, true);
        section(snapshot, "relay", relayFields, true);
        snapshot.put("peers", entries(peers, true)); snapshot.put("relays", entries(relays, true));
        return snapshot;
    }

    boolean hasChanges() {
        for (List<Field> fields : Arrays.asList(interfaceFields, transportFields, relayFields)) {
            for (Field field : fields) if (field.changed()) return true;
        }
        return changed(peers, originalPeers.length()) || changed(relays, originalRelays.length());
    }

    private static boolean changed(List<Entry> entries, int originalCount) {
        if (entries.size() != originalCount) return true;
        for (int index = 0; index < entries.size(); index++) {
            Entry entry = entries.get(index);
            if (entry.original == null || entry.original != index) return true;
            for (Field field : entry.fields) if (field.changed()) return true;
        }
        return false;
    }

    private static void section(JSONObject result, String key, List<Field> fields, boolean snapshot) throws JSONException {
        JSONObject values = new JSONObject();
        for (Field field : fields) if (snapshot || field.changed()) values.put(field.key, snapshot ? field.text() : field.value());
        if (values.length() > 0) result.put(key, values);
    }

    private static JSONArray entries(List<Entry> entries, boolean snapshot) throws JSONException {
        JSONArray values = new JSONArray();
        for (Entry entry : entries) {
            JSONObject object = new JSONObject().put("_index", entry.original == null ? JSONObject.NULL : entry.original);
            for (Field field : entry.fields) if (snapshot || entry.original == null || field.changed()) {
                object.put(field.key, snapshot ? field.text() : field.value());
            }
            values.put(object);
        }
        return values;
    }

    private final class Entry {
        final Integer original;
        final LinearLayout card = column();
        final List<Field> fields = new ArrayList<>();
        Entry(Integer original, JSONObject source, JSONObject restored, boolean peer, List<Entry> entries, LinearLayout parent) throws JSONException {
            this.original = original;
            card.setPadding(dp(getContext(), 16), dp(getContext(), 16), dp(getContext(), 16), dp(getContext(), 8));
            card.setBackground(background(getContext(), Color.WHITE));
            LinearLayout.LayoutParams layout = new LinearLayout.LayoutParams(-1, -2);
            layout.setMargins(0, dp(getContext(), 12), 0, dp(getContext(), 8)); card.setLayoutParams(layout);
            if (peer) {
                field(card, fields, "name", "Peer name", Kind.TEXT, source, restored, "");
                field(card, fields, "endpoint_id", "Public endpoint ID", Kind.TEXT, source, restored, "");
                field(card, fields, "allowed_ips", "Allowed IP prefixes", Kind.LIST, source, restored, new JSONArray());
                dropdown(card, fields, "connect", "Connection mode", source, restored, original == null ? "active" : "auto", new String[]{"auto", "active", "passive"});
                field(card, fields, "direct_addresses", "Direct addresses (optional, IP:port)", Kind.LIST, source, restored, new JSONArray());
                field(card, fields, "relay_url", "Peer relay URL (optional)", Kind.OPTIONAL, source, restored, "");
            } else {
                field(card, fields, "url", "Relay URL or hostname", Kind.TEXT, source, restored, "");
                field(card, fields, "token", "Access token (optional)", Kind.SECRET, source, restored, "");
            }
            Button remove = button(getContext(), peer ? "Remove peer" : "Remove relay");
            remove.setOnClickListener(view -> { entries.remove(this); parent.removeView(card); });
            card.addView(remove);
        }
    }

    private void field(LinearLayout parent, List<Field> fields, String key, String title, Kind kind, JSONObject source, JSONObject restored, Object fallback) throws JSONException {
        Object value = source.isNull(key) ? fallback : source.get(key);
        String initial;
        if (kind == Kind.LIST) {
            if (!(value instanceof JSONArray)) throw new IllegalArgumentException(title + " must be an array; use Raw TOML to fix it");
            JSONArray array = (JSONArray) value;
            List<String> lines = new ArrayList<>();
            for (int index = 0; index < array.length(); index++) lines.add(array.getString(index));
            initial = String.join("\n", lines);
        } else initial = value.toString();
        EditText input = new EditText(getContext());
        input.setTextSize(14); input.setTextColor(INK);
        if (key.equals("socks_proxy")) input.setHint("socks5h://127.0.0.1:1080");
        input.setInputType(kind == Kind.MTU ? InputType.TYPE_CLASS_NUMBER : InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS
                | (kind == Kind.LIST ? InputType.TYPE_TEXT_FLAG_MULTI_LINE : kind == Kind.SECRET ? InputType.TYPE_TEXT_VARIATION_PASSWORD : 0));
        input.setSingleLine(kind != Kind.LIST);
        if (kind == Kind.LIST) { input.setMinLines(2); input.setVerticalScrollBarEnabled(false); }
        input.setText(restored == null ? initial : restored.optString(key, initial));
        input.setImportantForAutofill(View.IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS);
        input.setSaveEnabled(false);
        input.setMinHeight(dp(getContext(), 48));
        parent.addView(label(getContext(), title, 13));
        parent.addView(input, new LinearLayout.LayoutParams(-1, -2)); space(parent, 10);
        fields.add(new Field(key, title, kind, initial, input));
    }

    private void dropdown(LinearLayout parent, List<Field> fields, String key, String title, JSONObject source, JSONObject restored, String fallback, String[] options) {
        String initial = source.optString(key, fallback);
        String current = restored == null ? initial : restored.optString(key, initial);
        Spinner input = new Spinner(getContext());
        input.setSaveEnabled(false);
        input.setAdapter(new ArrayAdapter<>(getContext(), android.R.layout.simple_spinner_dropdown_item, options));
        int selected = Arrays.asList(options).indexOf(current);
        if (selected < 0) throw new IllegalArgumentException("Unknown " + title.toLowerCase(java.util.Locale.ROOT) + "; use Raw TOML to fix it");
        input.setSelection(selected);
        parent.addView(label(getContext(), title, 13));
        parent.addView(input, new LinearLayout.LayoutParams(-1, dp(getContext(), 48))); space(parent, 10);
        fields.add(new Field(key, title, Kind.TEXT, initial, input));
    }

    private static final class Field {
        final String key, title, initial;
        final Kind kind;
        final View input;
        Field(String key, String title, Kind kind, String initial, View input) {
            this.key = key; this.title = title; this.kind = kind; this.initial = initial; this.input = input;
        }
        String text() { return input instanceof EditText ? ((EditText) input).getText().toString() : ((Spinner) input).getSelectedItem().toString(); }
        boolean changed() { return !text().equals(initial); }
        Object value() {
            String text = text().trim();
            if (kind == Kind.MTU) {
                try {
                    int mtu = Integer.parseInt(text);
                    if (mtu >= 1280 && mtu <= 9000) return mtu;
                } catch (NumberFormatException ignored) { }
                input.requestFocus(); throw new IllegalArgumentException("MTU must be between 1280 and 9000");
            }
            if (kind == Kind.LIST) {
                JSONArray values = new JSONArray();
                if (!text.isEmpty()) for (String item : text.split("[,\\s]+")) values.put(item);
                return values;
            }
            if ((kind == Kind.OPTIONAL || kind == Kind.SECRET) && text.isEmpty()) return JSONObject.NULL;
            return text;
        }
    }

    private LinearLayout column() { LinearLayout column = new LinearLayout(getContext()); column.setOrientation(VERTICAL); return column; }
    private static JSONObject state(JSONObject state, String section) { return state == null ? null : state.optJSONObject(section); }
    private static JSONObject object(JSONObject object, String key) {
        if (object.has(key) && !(object.opt(key) instanceof JSONObject)) throw new IllegalArgumentException(key + " must be a table; use Raw TOML to fix it");
        JSONObject child = object.optJSONObject(key); return child == null ? new JSONObject() : child;
    }
    private static JSONArray array(JSONObject object, String key) {
        if (object.has(key) && !(object.opt(key) instanceof JSONArray)) throw new IllegalArgumentException(key + " must be a list; use Raw TOML to fix it");
        JSONArray child = object.optJSONArray(key); return child == null ? new JSONArray() : child;
    }
}
