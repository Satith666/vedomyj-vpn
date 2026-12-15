package com.pultvpn.app.phone;

import android.app.Application;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.os.Build;

import com.pultvpn.app.core.Engine;

import java.io.File;

import libv2ray.Libv2ray;

/** Приложение: один движок на всё время жизни процесса. */
public final class App extends Application {
    public static final String CHANNEL = "vpn";
    public static final String NOTICES = "notices"; // заметные сообщения: «сайт закрыт блокировщиком» и т. п.
    private static App instance;
    private Engine engine;

    @Override
    public void onCreate() {
        super.onCreate();
        instance = this;
        // ядро Xray ищет списки сайтов (geosite.dat, geoip.dat) в этой папке
        File assets = new File(getFilesDir(), "assets");
        assets.mkdirs();
        try {
            Libv2ray.initCoreEnv(assets.getAbsolutePath(), "");
        } catch (Throwable ignored) {
            // без настройки окружения ядро всё равно запустится, просто без списков сайтов
        }
        if (Build.VERSION.SDK_INT >= 26) {
            NotificationChannel ch = new NotificationChannel(CHANNEL, "VPN", NotificationManager.IMPORTANCE_LOW);
            ch.setShowBadge(false);
            NotificationManager nm = (NotificationManager) getSystemService(NOTIFICATION_SERVICE);
            NotificationChannel notices = new NotificationChannel(NOTICES, "Сообщения", NotificationManager.IMPORTANCE_DEFAULT);
            if (nm != null) {
                nm.createNotificationChannel(ch);
                nm.createNotificationChannel(notices);
            }
        }
        engine = new Engine(new AndroidPlatform(this));
        // необработанное исключение в любом потоке — в журнал ошибок (и дальше, как обычно: Android закроет приложение)
        final Thread.UncaughtExceptionHandler old = Thread.getDefaultUncaughtExceptionHandler();
        Thread.setDefaultUncaughtExceptionHandler(new Thread.UncaughtExceptionHandler() {
            @Override
            public void uncaughtException(Thread t, Throwable e) {
                try {
                    engine.errors().recordExc(e, "поток " + t.getName());
                    engine.noteCrash(); // упало сразу после запуска — следующий запуск будет безопасным
                } catch (Throwable ignored) {
                    // журнал — помощник
                }
                if (old != null) {
                    old.uncaughtException(t, e);
                }
            }
        });
        recordPastExits();
        try { // 1.38.5: российские приложения мимо VPN (один раз на версию; выбор человека не трогается)
            engine.ruAppsStartup(launcherPackages(this));
        } catch (RuntimeException e) {
            engine.errors().recordExc(e, "российские приложения мимо VPN");
        }
        engine.start();
    }

    /**
     * 1.39.3: почему приложение закрылось в прошлый раз — Android 11+ хранит причины (вылет кода Java, вылет ядра,
     * «не отвечает» (ANR), нехватка памяти, убито системой). Вылет ядра (Go) и ANR не ловятся обычным перехватчиком —
     * без этого «Проверка программы» после вылета была пустой. Пишем в журнал ошибок по одному разу.
     */
    private void recordPastExits() {
        if (Build.VERSION.SDK_INT < 30) {
            return;
        }
        try {
            android.app.ActivityManager am = (android.app.ActivityManager) getSystemService(ACTIVITY_SERVICE);
            if (am == null) {
                return;
            }
            android.content.SharedPreferences sp = getSharedPreferences("exits", MODE_PRIVATE);
            long seen = sp.getLong("seen", 0);
            long newest = seen;
            for (android.app.ApplicationExitInfo x : am.getHistoricalProcessExitReasons(getPackageName(), 0, 10)) {
                if (x.getTimestamp() <= seen) {
                    continue;
                }
                newest = Math.max(newest, x.getTimestamp());
                int r = x.getReason();
                String what;
                if (r == android.app.ApplicationExitInfo.REASON_CRASH_NATIVE) {
                    what = "вылет ядра (native)";
                } else if (r == android.app.ApplicationExitInfo.REASON_ANR) {
                    what = "приложение не отвечало (ANR)";
                } else if (r == android.app.ApplicationExitInfo.REASON_CRASH) {
                    what = "вылет (Java)";
                } else if (r == android.app.ApplicationExitInfo.REASON_LOW_MEMORY) {
                    what = "Android закрыл: мало памяти";
                } else if (r == android.app.ApplicationExitInfo.REASON_EXCESSIVE_RESOURCE_USAGE) {
                    what = "Android закрыл: слишком много ресурсов";
                } else if (r == android.app.ApplicationExitInfo.REASON_SIGNALED) {
                    what = "Android закрыл (сигнал " + x.getStatus() + ")";
                } else {
                    continue; // обычный выход, обновление, «закрыть» пользователем — не ошибка
                }
                String trace = "";
                if (r == android.app.ApplicationExitInfo.REASON_CRASH_NATIVE || r == android.app.ApplicationExitInfo.REASON_ANR) {
                    try (java.io.InputStream in = x.getTraceInputStream()) {
                        if (in != null) {
                            byte[] buf = new byte[24000];
                            int n = 0;
                            int k;
                            while (n < buf.length && (k = in.read(buf, n, buf.length - n)) > 0) {
                                n += k;
                            }
                            trace = r == android.app.ApplicationExitInfo.REASON_CRASH_NATIVE ? readableTombstone(buf, n)
                                    : new String(buf, 0, n, "UTF-8");
                        }
                    } catch (Exception ignored) {
                        // трассы может не быть
                    }
                }
                engine.errors().record("crash", "Прошлый запуск: " + what,
                        (x.getDescription() == null ? "" : x.getDescription()) + " · память " + (x.getPss() / 1024) + " МБ · "
                                + new java.util.Date(x.getTimestamp()), trace, "выход приложения");
            }
            if (newest > seen) {
                sp.edit().putLong("seen", newest).apply();
            }
        } catch (Throwable ignored) {
            // помощник
        }
    }

    /** Отчёт о вылете ядра Android хранит в двоичном виде — достаём читаемое: имена библиотек (.so) и функций. */
    static String readableTombstone(byte[] buf, int n) {
        StringBuilder all = new StringBuilder();
        StringBuilder cur = new StringBuilder();
        java.util.LinkedHashSet<String> seen = new java.util.LinkedHashSet<String>();
        for (int i = 0; i <= n; i++) {
            int c = i < n ? buf[i] & 0xff : 0;
            if (c >= 0x20 && c < 0x7f) {
                cur.append((char) c);
                continue;
            }
            String w = cur.toString();
            cur.setLength(0);
            if (w.length() >= 6 && (w.contains(".so") || w.contains("signal") || w.contains("SIG") || w.contains("Cause")
                    || w.matches(".*[A-Za-z_]{4,}\\(.*") || w.contains("go"))) {
                String shortW = w.contains("/") ? w.substring(w.lastIndexOf('/') + 1) : w;
                if (seen.add(shortW) && seen.size() <= 40) {
                    all.append(shortW).append('\n');
                }
            }
        }
        return all.toString();
    }

    /** Установленные приложения с иконкой (видны по <queries> из манифеста — без QUERY_ALL_PACKAGES). */
    static java.util.List<String> launcherPackages(android.content.Context c) {
        java.util.List<String> out = new java.util.ArrayList<String>();
        android.content.pm.PackageManager pm = c.getPackageManager();
        android.content.Intent main = new android.content.Intent(android.content.Intent.ACTION_MAIN);
        main.addCategory(android.content.Intent.CATEGORY_LAUNCHER);
        for (android.content.pm.ResolveInfo ri : pm.queryIntentActivities(main, 0)) {
            String pkg = ri.activityInfo.packageName;
            if (!out.contains(pkg)) {
                out.add(pkg);
            }
        }
        return out;
    }

    public static App get() {
        return instance;
    }

    public static Engine engine() {
        return instance.engine;
    }
}
