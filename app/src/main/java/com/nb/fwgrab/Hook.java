package com.nb.fwgrab;

import android.os.Environment;

import java.io.File;
import java.io.FileOutputStream;
import java.io.FileWriter;
import java.io.InputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.text.SimpleDateFormat;
import java.util.Date;
import java.util.Locale;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

import de.robv.android.xposed.IXposedHookLoadPackage;
import de.robv.android.xposed.XC_MethodHook;
import de.robv.android.xposed.XposedBridge;
import de.robv.android.xposed.XposedHelpers;
import de.robv.android.xposed.callbacks.XC_LoadPackage;

/**
 * 九号固件抓取模块 v2
 *
 * v1 的问题：hook 了 okhttp3.internal.http.RealInterceptorChain.proceed，
 *   那是 OkHttp 的核心调用链，九号自己也有 OkHttp3Instrument 在 hook，
 *   两者叠加导致 App 所有网络请求失效（界面数据全变 --）。
 *
 * v2 的做法：只 hook 纯读取的位置，绝不拦截/修改调用链。
 *   1) okhttp3.Request.url()  —— 每次读请求 URL 时旁观一下
 *   2) okhttp3.Request$Builder.url(String) —— 兜底
 *   命中 /blueEncrypt/ 才丢进单线程队列异步下载，不阻塞任何调用。
 */
public class Hook implements IXposedHookLoadPackage {

    private static final String PKG = "cn.ninebot.ninebot";
    private static final String TAG = "NBfirmware";
    private static final String NEEDLE = "/blueEncrypt/";

    private static File outDir;
    private static volatile boolean inited = false;
    private static ExecutorService pool;

    @Override
    public void handleLoadPackage(XC_LoadPackage.LoadPackageParam lp) {
        if (!PKG.equals(lp.packageName)) {
            return;
        }
        outDir = new File(Environment.getExternalStorageDirectory(),
                "Android/data/" + PKG + "/files/fw");
        if (!outDir.exists()) {
            outDir.mkdirs();
        }
        logLine("v2 loaded; out=" + outDir.getAbsolutePath());

        // 单线程池：下载串行，绝不占用 App 的线程
        pool = Executors.newSingleThreadExecutor();

        hookRequestUrl(lp.classLoader);
        logLine("v2 ready");
    }

    /** 方案 A：旁观 Request.url() 的返回值（纯读，零干扰） */
    private void hookRequestUrl(final ClassLoader cl) {
        try {
            Class<?> reqCls = XposedHelpers.findClass("okhttp3.Request", cl);
            XposedHelpers.findAndHookMethod(reqCls, "url", new XC_MethodHook() {
                @Override
                protected void afterHookedMethod(MethodHookParam p) {
                    try {
                        Object u = p.getResult();
                        if (u == null) {
                            return;
                        }
                        String s = u.toString();
                        if (s != null && s.contains(NEEDLE)) {
                            onUrl(s);
                        }
                    } catch (Throwable ignored) {
                    }
                }
            });
            logLine("hooked Request.url()");
            inited = true;
        } catch (Throwable t) {
            logLine("hook Request.url failed: " + t);
        }
    }

    private static void onUrl(final String url) {
        if (pool == null) {
            return;
        }
        try {
            pool.execute(new Runnable() {
                @Override
                public void run() {
                    try {
                        download(url);
                    } catch (Throwable t) {
                        logLine("download err: " + t);
                    }
                }
            });
        } catch (Throwable t) {
            logLine("enqueue err: " + t);
        }
    }

    private static void download(String url) {
        String name = nameOf(url);
        File dst = new File(outDir, name);
        if (dst.exists() && dst.length() > 1024) {
            logLine("have " + name + " (" + dst.length() + "B)");
            return;
        }
        logLine("GET " + name);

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
                logLine("http " + code + " " + name);
                return;
            }

            long expect = -1;
            String clen = c.getHeaderField("Content-Length");
            if (clen != null) {
                try {
                    expect = Long.parseLong(clen);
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
                logLine("len mismatch " + total + "/" + expect);
                tmp.delete();
                return;
            }
            if (tmp.renameTo(dst)) {
                logLine("saved " + name + " " + total + "B");
                manifest(name, total, url);
            } else {
                logLine("rename failed " + name);
            }
        } catch (Throwable t) {
            logLine("dl fail " + name + ": " + t);
            tmp.delete();
        } finally {
            if (c != null) {
                c.disconnect();
            }
        }
    }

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

    private static void logLine(String s) {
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