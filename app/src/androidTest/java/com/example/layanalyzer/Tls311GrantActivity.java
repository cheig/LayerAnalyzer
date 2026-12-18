// Copyright (c) 2026 cheig; GPL-3.0.
package com.example.layanalyzer;

import android.app.Activity;
import android.content.ComponentName;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.net.Uri;
import android.os.Bundle;

/** Grants only the test provider's fixtures, from its owning test-APK UID. */
public class Tls311GrantActivity extends Activity {
    @Override public void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        ComponentName runner = new ComponentName(getPackageName(), "androidx.test.runner.AndroidJUnitRunner");
        try {
            String target = getPackageManager().getInstrumentationInfo(runner, 0).targetPackage;
            grantUriPermission(target, Uri.parse("content://" + getPackageName() + ".tls311.documents"),
                    Intent.FLAG_GRANT_READ_URI_PERMISSION | Intent.FLAG_GRANT_WRITE_URI_PERMISSION
                            | Intent.FLAG_GRANT_PREFIX_URI_PERMISSION);
        } catch (PackageManager.NameNotFoundException failure) {
            throw new IllegalStateException("Test runner unavailable", failure);
        }
        finish();
    }
}
