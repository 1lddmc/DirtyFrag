package df.root;

import android.content.pm.ApplicationInfo;

import java.io.File;
import java.io.IOException;
import java.io.RandomAccessFile;

/**
 * Locates the manager's ksud userspace binary inside an installed app's native library
 * directory.
 *
 * <p>The only reliable signal is the ELF program header: ksud is an independent executable
 * that bootstrap.c runs with execve, so its ELF carries a {@code PT_INTERP} segment naming the
 * dynamic linker. A JNI library - the ordinary content of a lib dir - is {@code dlopen}'d and
 * has no {@code PT_INTERP}. One check therefore covers both the fixed {@code libksud.so} the
 * KernelSU family and SukiSU Ultra package, and the randomised name SukiSU Nova gives its
 * daemon on every build ({@code lib} + ten lowercase letters + {@code .so}).
 */
final class KsudLocator {

    /** The name the KernelSU family and Ultra package ksud as. */
    private static final String FIXED_NAME = "libksud.so";

    private static final int PT_INTERP = 3;
    private static final int EM_AARCH64 = 183;
    private static final int EM_X86_64 = 62;

    private KsudLocator() {}

    /** The ksud binary this app carries, or null when it carries none we can name. */
    static File find(ApplicationInfo app) {
        if (app == null || app.nativeLibraryDir == null) return null;
        File[] files = new File(app.nativeLibraryDir).listFiles();
        if (files == null) return null;

        File fixed = null;
        File candidate = null;
        for (File f : files) {
            if (!f.isFile()) continue;
            if (!isExecutableElf(f)) continue;
            if (FIXED_NAME.equals(f.getName())) {
                fixed = f;
                break;
            }
            // More than one executable in a lib dir is possible in principle; the daemon is
            // the largest of them, the others being bundled helper tools.
            if (candidate == null || f.length() > candidate.length()) candidate = f;
        }
        return fixed != null ? fixed : candidate;
    }

    /** True when the file is a 64-bit executable ELF: magic, ABI, and a PT_INTERP segment. */
    private static boolean isExecutableElf(File f) {
        try (RandomAccessFile raf = new RandomAccessFile(f, "r")) {
            byte[] ehdr = new byte[64];
            int n = raf.read(ehdr);
            if (n < 20) return false;
            if (ehdr[0] != 0x7f || ehdr[1] != 'E' || ehdr[2] != 'L' || ehdr[3] != 'F') return false;
            if (ehdr[4] != 2) return false; // 64-bit only; ksud is never 32-bit
            int machine = le16(ehdr, 18);
            if (machine != EM_AARCH64 && machine != EM_X86_64) return false;
            if (n < 64) return false;

            long phoff = le64(ehdr, 32);
            int phentsize = le16(ehdr, 54);
            int phnum = le16(ehdr, 56);
            if (phoff <= 0 || phentsize < 56 || phnum <= 0 || phnum > 64) return false;

            byte[] ph = new byte[phentsize];
            for (int i = 0; i < phnum; i++) {
                raf.seek(phoff + (long) i * phentsize);
                if (raf.read(ph) != phentsize) return false;
                if (le32(ph, 0) == PT_INTERP) return true;
            }
            return false;
        } catch (IOException e) {
            return false;
        }
    }

    private static int le16(byte[] b, int off) {
        return (b[off] & 0xff) | ((b[off + 1] & 0xff) << 8);
    }

    private static int le32(byte[] b, int off) {
        return (b[off] & 0xff) | ((b[off + 1] & 0xff) << 8)
                | ((b[off + 2] & 0xff) << 16) | ((b[off + 3] & 0xff) << 24);
    }

    private static long le64(byte[] b, int off) {
        long v = 0;
        for (int i = 0; i < 8; i++) v |= (long) (b[off + i] & 0xff) << (8 * i);
        return v;
    }
}
