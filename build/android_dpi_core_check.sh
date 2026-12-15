#!/bin/bash
# 1.39.3: ядро проверки обхода замедлений с телефона — настоящим Xray и со СЛОМАННЫМ системным DNS (как у ядра
# внутри приложения на Android, где нет /etc/resolv.conf). Должны открываться обычные сайты и через «дробление TLS».
# Нужны: собранные классы coretest (OUT) и xray в PATH.
set -u
OUT="${TMPDIR:-/tmp}/pult-coretest-classes"
J="java -Dfile.encoding=UTF-8 -cp $OUT"
cd "$(dirname "$0")/../android/coretest"
$J Dump dpitest 20801 plain nohosts > /tmp/dpi_plain_nohosts.json
$J Dump dpitest 20802 plain hosts > /tmp/dpi_plain_hosts.json
$J Dump dpitest 20803 tls_10 nohosts > /tmp/dpi_tls_nohosts.json
$J Dump dpitest 20804 tls_10 hosts > /tmp/dpi_tls_hosts.json
sudo cp -L /etc/resolv.conf /tmp/resolv.bak
sudo rm -f /etc/resolv.conf
echo "nameserver 127.0.0.2" | sudo tee /etc/resolv.conf >/dev/null
# и обычный DNS (порт 53) наружу закрыт — как у провайдеров, которые его режут: остаётся только DoH ядра
sudo iptables -I OUTPUT -p udp --dport 53 ! -d 127.0.0.0/8 -j REJECT
sudo iptables -I OUTPUT -p tcp --dport 53 ! -d 127.0.0.0/8 -j REJECT
fail=0
for n in plain_nohosts:20801 plain_hosts:20802 tls_nohosts:20803 tls_hosts:20804; do
  name=${n%%:*}; port=${n##*:}
  xray run -c /tmp/dpi_$name.json > /tmp/xray_$name.log 2>&1 &
  pid=$!
  sleep 2
  code=$(curl -s -o /dev/null -m 15 -w '%{http_code}' -x http://127.0.0.1:$port https://www.gstatic.com/generate_204)
  code2=$(curl -s -o /dev/null -m 15 -w '%{http_code}' -x http://127.0.0.1:$port https://ya.ru/)
  if [ "$code" = "204" ] && [ "$code2" != "000" ]; then
    echo "[OK] ядро проверки ($name): сайты открываются без системного DNS ($code / $code2)"
  else
    echo "[FAIL] ядро проверки ($name): $code / $code2"; tail -n 20 /tmp/xray_$name.log; fail=1
  fi
  kill $pid 2>/dev/null; wait $pid 2>/dev/null
done
sudo iptables -D OUTPUT -p udp --dport 53 ! -d 127.0.0.0/8 -j REJECT
sudo iptables -D OUTPUT -p tcp --dport 53 ! -d 127.0.0.0/8 -j REJECT
sudo rm -f /etc/resolv.conf; sudo cp /tmp/resolv.bak /etc/resolv.conf
exit $fail
