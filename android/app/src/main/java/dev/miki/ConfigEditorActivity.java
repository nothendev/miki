package dev.miki;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.Intent;
import android.graphics.Color;
import android.graphics.Typeface;
import android.os.Build;
import android.os.Bundle;
import android.text.InputType;
import android.view.Gravity;
import android.view.View;
import android.view.WindowInsets;
import android.view.inputmethod.EditorInfo;
import android.view.inputmethod.InputMethodManager;
import android.widget.Button;
import android.widget.EditText;
import android.widget.FrameLayout;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.Toast;
import org.json.JSONObject;
import java.io.InputStream;
import static dev.miki.EditorUi.*;

public final class ConfigEditorActivity extends Activity {
    private static final int IMPORT = 1;
    private EditText raw;
    private ScrollView formScroll;
    private ConfigForm form;
    private Button formTab, rawTab, save, importFile;
    private String initialText, formBase;
    private boolean formMode;
    private boolean busy;
    private Draft retainedDraft;
    private final Runnable refreshStatus = this::refresh;

    @Override public void onCreate(Bundle saved) {
        super.onCreate(saved);
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setSaveFromParentEnabled(false);
        root.setFocusableInTouchMode(true);
        setContentView(root);
        if (Build.VERSION.SDK_INT >= 33) getOnBackInvokedDispatcher().registerOnBackInvokedCallback(
                android.window.OnBackInvokedDispatcher.PRIORITY_DEFAULT, this::requestClose);
        root.setOnApplyWindowInsetsListener((view, insets) -> {
            if (Build.VERSION.SDK_INT >= 30) {
                android.graphics.Insets safe = insets.getInsets(WindowInsets.Type.systemBars()
                        | WindowInsets.Type.displayCutout() | WindowInsets.Type.ime());
                view.setPadding(safe.left, safe.top, safe.right, safe.bottom);
            } else view.setPadding(insets.getSystemWindowInsetLeft(), insets.getSystemWindowInsetTop(),
                    insets.getSystemWindowInsetRight(), insets.getSystemWindowInsetBottom());
            return insets;
        });
        LinearLayout title = new LinearLayout(this);
        title.setPadding(dp(this, 20), dp(this, 8), dp(this, 12), 0);
        title.setGravity(Gravity.CENTER_VERTICAL);
        title.addView(heading(this, "Configuration"), new LinearLayout.LayoutParams(0, -2, 1));
        Button close = button(this, "Close"); close.setOnClickListener(view -> requestClose()); title.addView(close);
        root.addView(title);
        LinearLayout tabs = new LinearLayout(this);
        tabs.setPadding(dp(this, 12), 0, dp(this, 12), dp(this, 8));
        formTab = button(this, "Form"); rawTab = button(this, "Raw TOML");
        formTab.setOnClickListener(view -> showForm()); rawTab.setOnClickListener(view -> showRaw());
        tabs.addView(formTab, new LinearLayout.LayoutParams(0, -2, 1));
        tabs.addView(rawTab, new LinearLayout.LayoutParams(0, -2, 1)); root.addView(tabs);

        // The raw editor is a sibling of the form's ScrollView. Each mode has
        // exactly one vertical scroll owner, with no nested touch interception.
        FrameLayout body = new FrameLayout(this);
        root.addView(body, new LinearLayout.LayoutParams(-1, 0, 1));
        formScroll = new ScrollView(this);
        formScroll.setFillViewport(true); formScroll.setSaveEnabled(false);
        body.addView(formScroll, new FrameLayout.LayoutParams(-1, -1));
        // Inflate with android:scrollbars so View initializes the scrollbar
        // drawable before the editor becomes visible (including Android 13).
        raw = (EditText) getLayoutInflater().inflate(R.layout.raw_config_editor, body, false);
        raw.setTypeface(Typeface.MONOSPACE); raw.setTextSize(14); raw.setTextColor(INK);
        raw.setGravity(Gravity.TOP | Gravity.START);
        raw.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_FLAG_MULTI_LINE | InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS);
        raw.setSingleLine(false);
        raw.setHorizontallyScrolling(true);
        raw.setOverScrollMode(View.OVER_SCROLL_IF_CONTENT_SCROLLS);
        raw.setImeOptions(EditorInfo.IME_FLAG_NO_EXTRACT_UI);
        raw.setPadding(dp(this, 16), dp(this, 12), dp(this, 16), dp(this, 20));
        raw.setBackgroundColor(Color.WHITE);
        raw.setImportantForAutofill(View.IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS);
        raw.setSaveEnabled(false);
        body.addView(raw, new FrameLayout.LayoutParams(-1, -1));
        LinearLayout footer = new LinearLayout(this);
        footer.setPadding(dp(this, 12), dp(this, 8), dp(this, 12), dp(this, 8));
        importFile = button(this, "Import TOML"); save = button(this, "Save & validate");
        importFile.setOnClickListener(view -> startActivityForResult(new Intent(Intent.ACTION_OPEN_DOCUMENT)
                .setType("*/*").addCategory(Intent.CATEGORY_OPENABLE), IMPORT));
        save.setOnClickListener(view -> save());
        footer.addView(importFile, new LinearLayout.LayoutParams(0, -2, 1));
        footer.addView(save, new LinearLayout.LayoutParams(0, -2, 1)); root.addView(footer);

        Draft draft = (Draft) getLastNonConfigurationInstance();
        retainedDraft = draft;
        boolean openForm = draft == null ? saved == null || saved.getBoolean("formMode", true) : draft.formMode;
        work(() -> {
            Native.initialize(getApplicationContext());
            String initial = draft == null ? Profile.load(getApplicationContext()) : draft.initialText;
            String text = draft == null ? initial : draft.rawText;
            String base = draft != null && draft.formMode ? draft.formBase : text;
            // A malformed profile still opens in Raw TOML so it can be repaired.
            JSONObject model = null;
            if (openForm) {
                try { model = new JSONObject(Native.configJson(base)); }
                catch (Exception error) { /* keep the raw editor accessible */ }
            }
            return new Loaded(initial, text, base, model);
        }, loaded -> {
            initialText = loaded.initial;
            retainedDraft = null;
            raw.setText(loaded.text);
            formMode = false;
            if (loaded.model != null) {
                loadForm(loaded.base, loaded.model, draft == null ? null : draft.snapshot);
                if (draft != null) formScroll.post(() -> formScroll.scrollTo(0, draft.formScroll));
            }
            if (draft != null) raw.post(() -> {
                raw.setSelection(Math.min(draft.selection, raw.length()));
                raw.scrollTo(draft.rawX, draft.rawY);
            });
            updateTabs(); root.requestFocus();
        });
    }

    @Override protected void onStart() { super.onStart(); MikiVpnService.observers.add(refreshStatus); refresh(); }
    @Override protected void onStop() { MikiVpnService.observers.remove(refreshStatus); super.onStop(); }
    @Override protected void onSaveInstanceState(Bundle state) {
        state.putBoolean("formMode", formMode); super.onSaveInstanceState(state);
    }
    @Override public Object onRetainNonConfigurationInstance() {
        if (initialText == null) return retainedDraft;
        try {
            return new Draft(initialText, raw.getText().toString(), formBase, formMode,
                    form == null ? new JSONObject() : form.snapshot(), Math.max(0, raw.getSelectionStart()),
                    raw.getScrollX(), raw.getScrollY(), formScroll.getScrollY());
        } catch (Exception error) { return null; }
    }
    private record Draft(String initialText, String rawText, String formBase, boolean formMode,
                         JSONObject snapshot, int selection, int rawX, int rawY, int formScroll) {}
    private record Loaded(String initial, String text, String base, JSONObject model) {}

    private interface Apply<T> { void run(T value) throws Exception; }

    private <T> void work(Profile.Work<T> task, Apply<T> apply) {
        busy = true; refresh();
        Profile.submit(this, task, result -> {
            busy = false;
            try { apply.run(result); }
            catch (Exception | LinkageError error) { showError(error); }
            refresh();
        }, error -> { busy = false; refresh(); showError(error); });
    }

    private void loadForm(String text, JSONObject model, JSONObject snapshot) throws Exception {
        ConfigForm next = new ConfigForm(this, model, snapshot);
        formBase = text; form = next;
        formScroll.removeAllViews(); formScroll.addView(next);
        formMode = true; updateTabs();
    }
    private void showForm() {
        if (formMode || busy) return;
        String text = raw.getText().toString();
        work(() -> new JSONObject(Native.configJson(text)), model -> {
            loadForm(text, model, null); hideKeyboard();
        });
    }
    private void showRaw() {
        if (!formMode || busy) return;
        try {
            int selection = Math.max(0, raw.getSelectionStart()), x = raw.getScrollX(), y = raw.getScrollY();
            ConfigInput input = capture();
            work(input::render, next -> {
                if (!next.equals(raw.getText().toString())) raw.setText(next);
                formMode = false; updateTabs(); hideKeyboard();
                raw.post(() -> { raw.setSelection(Math.min(selection, raw.length())); raw.scrollTo(x, y); });
            });
        } catch (Exception | LinkageError error) { showError(error); }
    }
    private record ConfigInput(String base, String patch) {
        String render() { return patch == null ? base : Native.updateConfig(base, patch); }
    }
    private ConfigInput capture() throws Exception {
        return formMode ? new ConfigInput(formBase, form.patch().toString()) : new ConfigInput(raw.getText().toString(), null);
    }
    private void save() {
        if (MikiVpnService.state != MikiVpnService.State.DISCONNECTED || busy || initialText == null) return;
        try {
            ConfigInput input = capture();
            work(() -> {
                String text = input.render();
                Native.prepare(text, Profile.keyPath(getApplicationContext()));
                Profile.save(getApplicationContext(), text);
                return text;
            }, text -> {
                initialText = text;
                Toast.makeText(this, "Configuration saved", Toast.LENGTH_SHORT).show();
                finish();
            });
        } catch (Exception | LinkageError error) { showError(error); }
    }
    // Android 13+ uses the native OnBackInvokedDispatcher registered above.
    // Keep this entry point for the older releases supported by the app.
    @android.annotation.SuppressLint("GestureBackNavigation")
    @Override public void onBackPressed() { requestClose(); }
    private void requestClose() {
        if (busy) return;
        if (initialText == null) { finish(); return; }
        boolean dirty = formMode ? !formBase.equals(initialText) || form.hasChanges() : !raw.getText().toString().equals(initialText);
        if (!dirty) { finish(); return; }
        new AlertDialog.Builder(this).setTitle("Discard unsaved changes?")
                .setNegativeButton("Keep editing", null).setPositiveButton("Discard", (dialog, which) -> finish()).show();
    }
    @Override protected void onActivityResult(int request, int result, Intent data) {
        super.onActivityResult(request, result, data);
        if (request != IMPORT || result != RESULT_OK || data == null || data.getData() == null) return;
        android.net.Uri uri = data.getData();
        Runnable importDocument = () -> {
            work(() -> {
                try (InputStream input = getContentResolver().openInputStream(uri)) {
                    String text = Profile.read(input);
                    return new Loaded(initialText, text, text, new JSONObject(Native.configJson(text)));
                }
            }, loaded -> {
                raw.setText(loaded.text); formMode = false;
                updateTabs(); loadForm(loaded.base, loaded.model, null);
                Toast.makeText(this, "Imported · review and save to apply", Toast.LENGTH_SHORT).show();
            });
        };
        boolean dirty = formMode ? !formBase.equals(initialText) || form.hasChanges() : !raw.getText().toString().equals(initialText);
        if (dirty) new AlertDialog.Builder(this).setTitle("Replace unsaved changes?")
                .setNegativeButton("Cancel", null).setPositiveButton("Import", (dialog, which) -> importDocument.run()).show();
        else importDocument.run();
    }
    private void updateTabs() {
        raw.setVisibility(formMode ? View.GONE : View.VISIBLE);
        formScroll.setVisibility(formMode ? View.VISIBLE : View.GONE);
        for (Button tab : new Button[]{formTab, rawTab}) {
            boolean selected = (tab == formTab) == formMode;
            tab.setSelected(selected);
            tab.setTextColor(selected ? Color.WHITE : GREEN);
            tab.setBackgroundTintList(android.content.res.ColorStateList.valueOf(selected ? GREEN : 0xFFE5EFE8));
        }
    }
    private void refresh() {
        boolean editable = !busy && initialText != null && MikiVpnService.state == MikiVpnService.State.DISCONNECTED;
        save.setEnabled(editable); importFile.setEnabled(editable);
        formTab.setEnabled(editable); rawTab.setEnabled(editable); raw.setEnabled(editable);
        if (form != null) enable(form, editable);
    }
    private void hideKeyboard() {
        View focus = getCurrentFocus();
        if (focus != null) { getSystemService(InputMethodManager.class).hideSoftInputFromWindow(focus.getWindowToken(), 0); focus.clearFocus(); }
    }
    private void showError(Throwable error) {
        new AlertDialog.Builder(this).setTitle("Check configuration").setMessage(MikiVpnService.message(error)).setPositiveButton("OK", null).show();
    }
}
