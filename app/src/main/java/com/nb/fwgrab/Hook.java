package com.nb.fwgrab;

import android.os.Environment;

import java.io.File;
import java.io.FileOutputStream;
import java.io.FileWriter;
import java.io.InputStream;
import java.lang.reflect.Method;
import java.net.HttpURLConnection;
import java.net.URL;
import java.text.SimpleDateFormat;
import java.util.Date;
import java.util.Locale;

import de.robv.android.xposed.IXposedHookLoadPackage;
import de.robv.android.xposed.XC_MethodHook;
import de.robv.android.xposed.XposedBridge;
import de.robv.android.xposed.XposedHelpers;
import de.robv.android.xposed.callbacks.XC_LoadPackage;

/**
 * 九号固件抓取模块
 *
 * 作用：hook 九号出行 App 的网络层，捕获服务器下发的固件签名直链
 *      （ota-bj.ninebot.com/blueEncrypt/...），立即下载到手机。
 *
 * 产物目录（无需额外存储权限，就是九号 App 的外部私有目录）：
 *   /sdcard/Android/data/cn.ninebot.ninebot/files/fw/
 *     ├── TFT_0156.bin      固件本体（原始加密包，设备自己会解）
 *     ├── DIS_xxxx.bin      其它部件
 *     ├── manifest.txt      下载记录
 *     └── hook.log          运行日志
 */
public class Hook implements IXposedHookLoadPackage {

    private static final String PKG = "cn.ninebot.ninebot";
    private static final String TAG = "NBfirmware";
    private static final Object LOCK = new Object();

    private static File outDir;

    @Override
    public void handleLoadPackage(XC_LoadPackage.LoadPackageParam lp) {
        if (!PKG.equals(lp.packageName)) {
            return;
        }

        outDir = new File(Environment.getExternalStorageDirectory(),
                "Android/data/" + PKG + "/files/fw");
        if (!outDir.exists() && !outDir.mkdirs()) {
            XposedBridge.log(TAG + ": cannot create " + outDir);
        }
        log("module loaded; out=" + outDir.getAbsolutePath());

        hookOkHttp(lp.classLoader);
        log("ready");
    }

    /** hook OkHttp 拦截链，读取每个请求的 URL */
    private void hookOkHttp(ClassLoader cl) {
        try {
            Class<?> ric = XposedHelpers.findClass(
                    "okhttp3.internal.http.RealInterceptorChain", cl);
            XposedBridge.hookAllMethods(ric, "proceed", new XC_MethodHook() {
                @Override
                protected void beforeHookedMethod(MethodHookParam p) {
                    try {
                        for (Object a : p.args) {
                            if (a == null) {
                                continue;
                            }
                            if (!a.getClass().getName().contains("okhttp3.Request")) {
                                continue;
                            }
                            String url = urlOf(a);
                            if (url != null && url.contains("/blueEncrypt/")) {
                                log("capture " + url);
                                grab(url);
                            }
                            break;
                        }
                    } catch (Throwable t) {
                        log("hook body err: " + t);
                    }
                }
            });
            log("okhttp hooked");
        } catch (Throwable t) {
            log("okhttp hook failed: " + t);
        }
    }

    private static String urlOf(Object req) {
        try {
            Method m = req.getClass().getMethod("url");
            Object u = m.invoke(req);
            return u == null ? null : u.toString();
        } catch (Throwable t) {
            return null;
        }
    }

    /** 后台线程下载，避免阻塞 App 主线程 */
    private static void grab(final String url) {
        new Thread(new Runnable() {
            @Override
            public void run() {
                download(url);
            }
        }, "nb-fw-grab").start();
    }

    private static void download(String url) {
        String name = nameOf(url);
        File dst = new File(outDir, name);
        if (dst.exists() && dst.length() > 1024) {
            log("already have " + name + " (" + dst.length() + " bytes)");
            return;
        }

        synchronized (LOCK) {
            File tmp = new File(outDir, name + ".part");
            HttpURLConnection c = null;
            try {
                c = (HttpURLConnection) new URL(url).openConnection();
                c.setRequestProperty("User-Agent", "okhttp/4.9.1");
                c.setConnectTimeout(20000);
                c.setReadTimeout(180000);
                c.setInstanceFollowRedirects(true);

                int code = c.getResponseCode();
                if (code != 200) {
                    log("http " + code + " for " + name);
                    return;
                }

                long expect = -1;
                String cl = c.getHeaderField("Content-Length");
                if (cl != null) {
                    try {
                        expect = Long.parseLong(cl);
                    } catch (NumberFormatException ignored) {
                    }
                }

                InputStream in = c.getInputStream();
                FileOutputStream fos = new FileOutputStream(tmp);
                byte[] buf = new byte[65536];
                long total = 0;
                int n;
                while ((n = in.read(buf)) > 0) {
                    fos.write(buf, 0, n);
                    total += n;
                }
                fos.flush();
                fos.close();
                in.close();

                if (expect > 0 && total != expect) {
                    log("length mismatch " + total + "/" + expect + " for " + name);
                    tmp.delete();
                    return;
                }

                if (tmp.renameTo(dst)) {
                    log("saved " + name + " " + total + " bytes");
                    manifest(name, total, url);
                } else {
                    log("rename failed for " + name);
                }
            } catch (Throwable t) {
                log("download failed " + name + ": " + t);
                tmp.delete();
            } finally {
                if (c != null) {
                    c.disconnect();
                }
            }
        }
    }

    /** 从 URL 生成文件名：部件_原文件名 */
    private static String nameOf(String url) {
        try {
            String path = new URL(url).getPath();
            String[] seg = path.split("/");
            String file = seg[seg.length - 1];
            if (file.isEmpty()) {
                file = "firmware.bin";
            }
            String part = seg.length >= 4 ? seg[2] : "FW";
            return part + "_" + file;
        } catch (Throwable t) {
            return "firmware.bin";
        }
    }

    private static void manifest(String name, long size, String url) {
        try {
            FileWriter w = new FileWriter(new File(outDir, "manifest.txt"), true);
            w.write(new SimpleDateFormat("yyyy-MM-dd HH:mm:ss", Locale.US).format(new Date())
                    + "  " + name + "  " + size + " bytes\n");
            w.close();
        } catch (Throwable ignored) {
        }
    }

    private static void log(String s) {
        XposedBridge.log(TAG + ": " + s);
        if (outDir == null) {
            return;
        }
        try {
            FileWriter w = new FileWriter(new File(outDir, "hook.log"), true);
            w.write(new SimpleDateFormat("MM-dd HH:mm:ss", Locale.US).format(new Date())
                    + " " + s + "\n");
            w.close();
        } catch (Throwable ignored) {
        }
    }
}