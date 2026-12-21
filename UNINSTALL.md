# Удаление PBR с сохранением AmneziaWG

Инструкция для установки через `install.sh` этого репозитория. Она возвращает панель AmneziaWG к состоянию, которое было перед установкой PBR. Если после установки PBR вы обновляли AmneziaWG или меняли её файлы вручную, сначала сверьте версии исходных файлов в копии.

## VPN Suite 0.5.1

Шаги ниже относятся к отдельному PBR-установщику. У единого пакета отдельная служба входящего AmneziaWG. Её можно выключить в панели кнопкой «Остановить». Перед полным удалением сохраните настройки AmneziaWG и Sidegate. Сведения о проверенных сценариях приведены в [матрице](COMPATIBILITY.md).

## 1. Сохраните копию

Сделайте штатный бэкап UniFi и сохраните на компьютере копию `/data/awg-native`. В ней профили AmneziaWG, ключи и настройки. При установке PBR скрипт выводит путь `Installer backup` к папке вида `/data/awg-native/backup/pre-vpn-access.XXXXXX`. Найдите именно эту папку. Для ручной установки без такой копии потребуются четыре исходных файла той же сборки AmneziaWG.

## 2. Снимите PBR и верните панель AmneziaWG

Выполните через SSH от root. Подставьте путь из предыдущего шага вместо `XXXXXX`. Служба веб-панели будет кратковременно остановлена.

```sh
(
  set -eu
  cd /data/awg-native
  backup=/data/awg-native/backup/pre-vpn-access.XXXXXX
  for file in panel-module.js panel_service.py ui_adapter.py recovery.py; do
    test -s "$backup/$file"
  done
  test -f vpn_access_pilot.py
  exec 9>/run/awg-native-recovery.lock
  flock 9
  systemctl stop awg-native-panel
  python3 vpn_access_pilot.py rollback
  for file in panel-module.js panel_service.py ui_adapter.py recovery.py; do
    cp -p -- "$backup/$file" "$file"
  done
  python3 prepare_install.py
  python3 maintain.py
  python3 recovery.py --register
  systemctl start awg-native-panel
  systemctl is-active awg-native awg-native-panel awg-native-recover.timer
)
```

Обновите ресурсы панели через `/proxy/network/awg-native/refresh` на своём шлюзе. В разделе VPN должна остаться вкладка **AmneziaWG Client**. Команда `iptables-save | grep AWG_VPN_ACCESS` должна вернуть пустой вывод. Текущее восстановление `/data/awg-native/recovery/payload` должно быть от сборки без PBR.

## 3. Очистите остатки перед чистой переустановкой

После проверки работы AmneziaWG можно убрать файлы PBR. Сначала убедитесь, что копия из первого шага уже хранится на компьютере.

```sh
cd /data/awg-native
rm -f -- vpn_access_pilot.py vpn-access-policy.json vpn-access-backup.json
rm -f -- __pycache__/vpn_access_pilot.*.pyc /run/awg-vpn-access-pending.json
```

- Удалите только каталог установочного бэкапа PBR из первого шага и его копии с тем же именем в `ui-history/*/backup/`.
- Если в `recovery/payload.previous/files/` остался `vpn_access_pilot.py` или старая панель с пунктом `client-access`, вынесите весь `payload.previous` в локальный бэкап. Текущий `recovery/payload` должен остаться на шлюзе.
- Уберите временную папку, куда распаковали установщик PBR. Историю журналов можно оставить.
- Сохраните `connections/` и рабочие файлы AmneziaWG. Они нужны для существующих туннелей.

Полностью удалять AmneziaWG нужно её собственным установщиком удаления. Это отдельная операция.
