package com.pultvpn.app.phone;

import com.jcraft.jsch.ChannelExec;
import com.jcraft.jsch.HostKey;
import com.jcraft.jsch.HostKeyRepository;
import com.jcraft.jsch.JSch;
import com.jcraft.jsch.Session;
import com.jcraft.jsch.UserInfo;
import com.pultvpn.app.core.Engine;
import com.pultvpn.app.core.HostKeys;
import com.pultvpn.app.core.Text;

import java.io.BufferedReader;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.util.Properties;

/** SSH для мастера своего сервера. Пароль используется только для входа и нигде не сохраняется. */
final class Ssh {
    private Ssh() {
    }

    static final long TIMEOUT_MS = 15 * 60 * 1000L;

    /** 1.39.4: ключ сервера запоминается при первом входе; у знакомого сервера ключ другой — пароль не уходит. */
    static final class Known implements HostKeyRepository {
        private final HostKeys keys;
        private final String name;
        volatile boolean changed;

        Known(HostKeys keys, String name) {
            this.keys = keys;
            this.name = name;
        }

        @Override
        public int check(String host, byte[] key) {
            if (HostKeys.CHANGED.equals(keys.check(name, key))) {
                changed = true;
                return CHANGED;
            }
            return OK;
        }

        @Override
        public void add(HostKey hostkey, UserInfo ui) {
        }

        @Override
        public void remove(String host, String type) {
        }

        @Override
        public void remove(String host, String type, byte[] key) {
        }

        @Override
        public String getKnownHostsRepositoryID() {
            return "enigma";
        }

        @Override
        public HostKey[] getHostKey() {
            return new HostKey[0];
        }

        @Override
        public HostKey[] getHostKey(String host, String type) {
            return new HostKey[0];
        }
    }

    static void run(HostKeys keys, String host, int port, String user, String password, String script,
                    Engine.LineSink out, final Engine.Stop stop) throws Exception {
        JSch jsch = new JSch();
        Known known = new Known(keys, HostKeys.name(host, port));
        jsch.setHostKeyRepository(known);
        final Session session = jsch.getSession(user, host, port);
        session.setPassword(password);
        Properties cfg = new Properties();
        cfg.put("StrictHostKeyChecking", "yes"); // решает Known: новый сервер запоминается, подменённый — отказ
        cfg.put("PreferredAuthentications", "password,keyboard-interactive");
        session.setConfig(cfg);
        session.setServerAliveInterval(15000);
        try {
            session.connect(20000);
        } catch (Exception e) {
            if (known.changed) {
                throw new Exception(Text.t("ключ сервера изменился. Переустанавливал сервер — убери его из списка в программе"
                        + " и добавь заново. Нет — не вводи пароль: соединение, возможно, перехватывают.",
                        "the server's key has changed. If you reinstalled the server, remove it from the list in the app"
                        + " and add it again. If not, do not enter the password: the connection may be intercepted."));
            }
            throw e;
        }
        ChannelExec ch = null;
        final long started = System.currentTimeMillis();
        Thread watchdog = new Thread(new Runnable() {
            @Override
            public void run() {
                // «Стоп» и слишком долгая установка обрывают соединение — чтение тогда сразу закончится
                while (session.isConnected()) {
                    if (stop.stopped() || System.currentTimeMillis() - started > TIMEOUT_MS) {
                        session.disconnect();
                        return;
                    }
                    try {
                        Thread.sleep(500);
                    } catch (InterruptedException e) {
                        return;
                    }
                }
            }
        }, "ssh-watchdog");
        watchdog.setDaemon(true);
        watchdog.start();
        try {
            ch = (ChannelExec) session.openChannel("exec");
            ch.setCommand("bash -s");
            OutputStream stdin = ch.getOutputStream();
            InputStream stdout = ch.getInputStream();
            ch.connect(20000);
            stdin.write(script.getBytes(StandardCharsets.UTF_8));
            stdin.flush();
            stdin.close();
            BufferedReader r = new BufferedReader(new InputStreamReader(stdout, StandardCharsets.UTF_8));
            String line;
            while ((line = r.readLine()) != null) {
                out.line(line);
            }
        } finally {
            if (ch != null) {
                ch.disconnect();
            }
            session.disconnect();
            watchdog.interrupt();
        }
    }
}
