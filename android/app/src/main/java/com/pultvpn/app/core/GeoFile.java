package com.pultvpn.app.core;

import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.HashMap;
import java.util.Map;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

/**
 * 1.34: списки заблокированных сайтов файлом из Telegram (как pult/geofile.py): Enigma-lists-ГГГГ-ММ-ДД.zip.
 * Внутри lists.json — {"payload": "<JSON>", "sig": "<base64>"} (тот же ключ выпусков, что у обновлений),
 * payload {"kind": "lists", "date", "source", "files": {имя: {"sha256", "size"}}}, и сами geosite.dat, geoip.dat.
 * Оба списка сначала распаковываются рядом и сверяются по размеру и SHA-256, потом заменяются вместе.
 * Если в приложении есть открытый ключ (Update.PUBLIC_N) — ставится только подписанный файл.
 */
public final class GeoFile {
    private GeoFile() {
    }

    public static final long MAX_FILE = 200L * 1024 * 1024;
    static final long MIN_SIZE = 10_000;
    static final String[] FILES = {"geosite.dat", "geoip.dat"};

    public static final class Info {
        public String date = "";
        public String source = "";
        public boolean trusted;
    }

    /** Это файл списков (по содержимому, а не по имени)? */
    public static boolean isListsFile(File f) {
        try (ZipFile z = new ZipFile(f)) {
            return z.getEntry("lists.json") != null;
        } catch (IOException e) {
            return false;
        }
    }

    /** Проверить и поставить оба списка в папку assets. n пустой — сборка без ключа (подпись не требуется). */
    public static Info install(File zip, File assets, String n, long e) throws Engine.UserError {
        String bad = Text.t("это не файл списков Enigma (или он повреждён)", "this isn't an Enigma lists file (or it's damaged)");
        if (zip.length() > MAX_FILE) {
            throw new Engine.UserError(Text.t("файл слишком большой для списков сайтов", "the file is too big for site lists"));
        }
        Info info = new Info();
        Map<String, File> tmp = new HashMap<String, File>();
        try (ZipFile z = new ZipFile(zip)) {
            ZipEntry je = z.getEntry("lists.json");
            if (je == null || je.getSize() > 64 * 1024) {
                throw new Engine.UserError(bad);
            }
            Map<String, Object> signed = Json.parseObject(new String(readAll(z.getInputStream(je), 64 * 1024), StandardCharsets.UTF_8));
            String payload = Json.str(signed, "payload");
            Map<String, Object> manifest = Json.parseObject(payload);
            if (!"lists".equals(Json.str(manifest, "kind")) || !Json.str(manifest, "date").matches("\\d{4}-\\d{2}-\\d{2}")) {
                throw new Engine.UserError(bad);
            }
            if (!n.isEmpty()) {
                byte[] sig;
                try {
                    sig = java.util.Base64.getDecoder().decode(Json.str(signed, "sig"));
                } catch (IllegalArgumentException ex) {
                    sig = new byte[0];
                }
                info.trusted = Update.rsaVerify(payload.getBytes(StandardCharsets.UTF_8), sig, new BigInteger(n), BigInteger.valueOf(e));
                if (!info.trusted) {
                    throw new Engine.UserError(Text.t("файл не подписан автором программы — не ставлю (возможно, подделка)",
                            "the file isn't signed by the app's author — not installing it (it may be a fake)"));
                }
            }
            info.date = Json.str(manifest, "date");
            info.source = Json.str(manifest, "source");
            Map<String, Object> want = Json.map(manifest, "files");
            assets.mkdirs();
            for (String name : FILES) {
                Map<String, Object> meta = Json.map(want, name);
                ZipEntry ze = z.getEntry(name);
                long size = Json.num(meta, "size", -1);
                // размер из описания сверяем до распаковки: «бомба» из маленького zip не распакуется
                if (ze == null || ze.getSize() != size || size < MIN_SIZE || size > MAX_FILE) {
                    throw new Engine.UserError(Text.t("файл списков повреждён (не тот размер)", "the lists file is damaged (wrong size)"));
                }
                File t = new File(assets, name + ".file");
                tmp.put(name, t);
                MessageDigest md = MessageDigest.getInstance("SHA-256");
                long got = 0;
                try (InputStream in = z.getInputStream(ze); OutputStream out = new FileOutputStream(t)) {
                    byte[] buf = new byte[1 << 16];
                    for (int r; (r = in.read(buf)) > 0; ) {
                        got += r;
                        if (got > size) {
                            throw new Engine.UserError(Text.t("файл списков повреждён (не тот размер)", "the lists file is damaged (wrong size)"));
                        }
                        md.update(buf, 0, r);
                        out.write(buf, 0, r);
                    }
                }
                if (got != size || !hex(md.digest()).equals(Json.str(meta, "sha256"))) {
                    throw new Engine.UserError(Text.t("файл списков повреждён (не совпала контрольная сумма)",
                            "the lists file is damaged (checksum mismatch)"));
                }
            }
            for (String name : FILES) {
                File dst = new File(assets, name);
                dst.delete();
                if (!tmp.get(name).renameTo(dst)) {
                    throw new Engine.UserError(Text.t("Не удалось сохранить списки сайтов.", "Could not save site lists."));
                }
            }
            tmp.clear();
            return info;
        } catch (Engine.UserError ex) {
            throw ex;
        } catch (Exception ex) {
            throw new Engine.UserError(bad);
        } finally {
            for (File t : tmp.values()) {
                t.delete();
            }
        }
    }

    static byte[] readAll(InputStream in, int max) throws IOException {
        try (InputStream s = in) {
            java.io.ByteArrayOutputStream out = new java.io.ByteArrayOutputStream();
            byte[] buf = new byte[8192];
            for (int r; (r = s.read(buf)) > 0; ) {
                out.write(buf, 0, r);
                if (out.size() > max) {
                    throw new IOException("too big");
                }
            }
            return out.toByteArray();
        }
    }

    static String hex(byte[] b) {
        StringBuilder sb = new StringBuilder();
        for (byte x : b) {
            sb.append(String.format("%02x", x & 0xff));
        }
        return sb.toString();
    }
}
