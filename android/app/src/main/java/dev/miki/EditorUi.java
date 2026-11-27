package dev.miki;

import android.content.Context;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.view.View;
import android.view.ViewGroup;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.TextView;

final class EditorUi {
    static final int INK = 0xFF183A32, MUTED = 0xFF60756D, GREEN = 0xFF177B68;
    static int dp(Context context, int value) {
        return Math.round(value * context.getResources().getDisplayMetrics().density);
    }
    static TextView label(Context context, String text, int size) {
        TextView view = new TextView(context);
        view.setText(text); view.setTextSize(size); view.setTextColor(INK);
        return view;
    }
    static TextView heading(Context context, String text) {
        TextView view = label(context, text, 21);
        view.setTypeface(Typeface.DEFAULT, Typeface.BOLD);
        return view;
    }
    static Button button(Context context, String text) {
        Button view = new Button(context);
        view.setText(text); view.setAllCaps(false); view.setTextColor(GREEN);
        view.setMinHeight(dp(context, 48));
        return view;
    }
    static GradientDrawable background(Context context, int color) {
        GradientDrawable background = new GradientDrawable();
        background.setColor(color); background.setCornerRadius(dp(context, 12));
        return background;
    }
    static void space(LinearLayout parent, int height) {
        parent.addView(new View(parent.getContext()), new LinearLayout.LayoutParams(1, dp(parent.getContext(), height)));
    }
    static void enable(View view, boolean enabled) {
        view.setEnabled(enabled);
        if (view instanceof ViewGroup) {
            ViewGroup group = (ViewGroup) view;
            for (int index = 0; index < group.getChildCount(); index++) enable(group.getChildAt(index), enabled);
        }
    }
    private EditorUi() {}
}
