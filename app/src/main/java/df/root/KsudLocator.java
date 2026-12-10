package df.root;

import android.content.pm.ApplicationInfo;

import java.io.BufferedInputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;

/**
 * Locates the manager's ksud userspace binary, following the same approach GhostLock uses:
 * a package-name allow-list, the fixed {@code libksud.so} name for most managers, and a
 * content signature for the one manager (SukiSU Nova) that randomises the daemon's library
 * name on every build.
 *
 * <p>The signature is {@code userspace/ksud/src} - ksud's Rust source path, which is baked
 * into its panic locations and therefore survives whatever name the binary is packaged
 * under. A random third-party {@code .so} does not carry it, which is what keeps the picker
 * from misidentifying an ordinary app as a root manager.
 */
final class KsudLocator {

    /** Managers the picker recognises. Everything outside this set is ignored. */
    private static final String[] KNOWN_MANAGERS = {
            "org.bakasu.bakasu",
            "com.kowx712.supermanager",
            "me.weishu.kernelsu.pr",
            "me.weishu.kernelsu",
            "com.sukisu.ultra.pr",
            "com.sukisu.ultra",
            "com.sukisu.nova",
            "com.resukisu.resukisu",
    };

    /** The managers whose daemon is packaged under a randomised name - the only set that
     *  needs the content signature instead of the fixed libksud.so name. */
    private static final String[] RANDOM_NAME_MANAGERS = {
            "com.sukisu.nova",
            "com.sukisu.nova.pr",
    };

    /** ksud's Rust source path - the content signature that survives renaming. */
    private static final byte[] KSUD_SIGNATURE =
            "userspace/ksud/src".getBytes(StandardCharsets.UTF_8);

    private static final String FIXED_NAME = "libksud.so";
    private static final long MAX_LIB_SIZE = 64L * 1024 * 1024;

    private KsudLocator() {}

    /** The ksud binary this app carries, or null when it carries none we can name. */
    static File find(ApplicationInfo app) {
        if (app == null || app.nativeLibraryDir == null || app.packageName == null) return null;
        if (!knownManager(app.packageName)) return null;

        File dir = new File(app.nativeLibraryDir);
        File fixed = new File(dir, FIXED_NAME);
        if (fixed.isFile()) return fixed;

        if (!randomNameManager(app.packageName)) return null;

        File[] files = dir.listFiles(f ->
                f.isFile()
                        && f.getName().startsWith("lib")
                        && f.getName().endsWith(".so")
                        && f.length() <= MAX_LIB_SIZE);
        if (files == null) return null;
        for (File f : files) {
            if (containsSignature(f)) return f;
        }
        return null;
    }

    private static boolean knownManager(String pkg) {
        for (String p : KNOWN_MANAGERS) if (p.equals(pkg)) return true;
        return false;
    }

    private static boolean randomNameManager(String pkg) {
        for (String p : RANDOM_NAME_MANAGERS) if (p.equals(pkg)) return true;
        return false;
    }

    /** KMP search for KSUD_SIGNATURE over the file's bytes. */
    private static boolean containsSignature(File f) {
        byte[] pat = KSUD_SIGNATURE;
        int[] lps = buildLps(pat);
        try (InputStream in = new BufferedInputStream(new FileInputStream(f), 1 << 16)) {
            int j = 0;
            int b;
            while ((b = in.read()) != -1) {
                byte c = (byte) b;
                while (j > 0 && c != pat[j]) j = lps[j - 1];
                if (c == pat[j]) {
                    if (++j == pat.length) return true;
                }
            }
        } catch (IOException e) {
            return false;
        }
        return false;
    }

    private static int[] buildLps(byte[] pat) {
        int[] lps = new int[pat.length];
        int len = 0;
        for (int i = 1; i < pat.length; ) {
            if (pat[i] == pat[len]) {
                lps[i++] = ++len;
            } else if (len != 0) {
                len = lps[len - 1];
            } else {
                lps[i++] = 0;
            }
        }
        return lps;
    }
}
