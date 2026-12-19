# Sieć host-only między serwerem a klientem (T09)

Cel: druga karta w obu VM, sieć host-only VirtualBox `192.168.56.0/24`, serwer `192.168.56.10`, klient `192.168.56.20`. Adresy statyczne, tylko IPv4, bez bramy i DNS na tej karcie (D06, D07, D29). Pierwsza karta zostaje bez zmian; na serwerze to `enp0s3` (mostkowana, DHCP, niesie SSH). Sprawdzamy sieć bez naszego kodu, bo jej awaria w dniu demo to największe ryzyko projektu.

Znaczniki: **[host]** komputer z VirtualBox, **[serwer]** maszyna `BUS-server`, **[klient]** druga VM. Ścieżka główna zakłada NetworkManager (na serwerze pewny); klient bez niego: dodatek A. Wartości "oczekiwane" pochodzą z serwera z 2026-12-19.

**Sprawdzone na serwerze** (stan sieci przed i po pracy identyczny): polecenia tylko do odczytu; składnia `nmcli connection add` i `modify` w trybie `nmcli --offline`; wpis ifupdown przez `ifup --no-act`; `ip tuntap add/del` w prywatnej przestrzeni nazw; kod TCP z kroku 5 na `127.0.0.1`; funkcja `sprawdz`.
**Niesprawdzone:** VirtualBox i host (menu z dokumentacji, polecenia hosta z pamięci); polecenia zmieniające nie były stosowane, w tym dodanie profilu dla karty, której jeszcze nie ma, i zachowanie NetworkManagera przy pierwszym starcie z nową kartą; klient (system nieznany); nazwa `enp0s8` to przypuszczenie; restart i test bez Wi-Fi.

## 1. Przed wyłączeniem maszyn

1.1. **[serwer]** Zapisz pracę w git (commit) i sprawdź, że nic nie zostało niezapisane:

```
git -C /home/beton/VPN-TLS-server/bus-vpn status --short; git -C /home/beton/VPN-TLS-server/bus-vpn log --oneline -3
```

Oczekiwane: najpierw nic, potem ostatnie commity. **Wyłączenie serwera w kroku 1.4 zamyka wszystkie otwarte sesje SSH i programy w nich uruchomione** (edytory, testy w toku), więc zakończ je wcześniej. Pliki zostają na dysku, a stan pracy jest w git. Po starcie połącz się z serwerem ponownie i przejdź do `/home/beton/VPN-TLS-server/bus-vpn`. Wynik kroku 8 odeślij po jego wykonaniu. Krok 6 odłącza Wi-Fi hosta: sesja przez stary adres `192.168.1.33` przestanie wtedy odpowiadać, więc dalszą pracę prowadź przez `192.168.56.10` (6.1).

1.2. **[serwer, klient]** Zapisz stan i sprawdź, kto zarządza siecią:

```
ip -br addr
ip route show default | tee ~/default-before.txt
nmcli -t -f DEVICE,TYPE,STATE,CONNECTION dev
```

Oczekiwane na serwerze: `enp0s3 UP 192.168.1.33/24 ...` (adres SSH; po restarcie może być inny), `default via 192.168.1.1 dev enp0s3 proto dhcp src 192.168.1.33 metric 100`, `enp0s3:ethernet:connected:Wired connection 1`. Pierwsza karta `connected` w `nmcli` oznacza NetworkManager: idź dalej. Inaczej, albo brak `nmcli`: dodatek A.

1.3. **[serwer, klient]** Dodaj profil nowej karty **przed** wyłączeniem. Powód: profil pierwszej karty, `Wired connection 1`, nie jest przypięty do żadnej karty (`connection.interface-name` puste, priorytet 0), więc pasuje do każdej karty Ethernet. Przy pierwszym starcie z drugą kartą NetworkManager mógłby przypisać go nowej karcie (bez DHCP) i zostawić `enp0s3` bez adresu: SSH zamilknie. Profil `hostonly` przypięty do nowej karty, z wyższym priorytetem, wygrywa na niej. Dla karty, której jeszcze nie ma, niczego teraz nie zmienia.

```
IF=enp0s8
sprawdz() { [ "$IF" != "$(ip route show default | awk '{print $5; exit}')" ] || { echo "STOP: $IF niesie trasę domyślną"; return 1; }; }
```

`sprawdz` odmawia, gdy `IF` to karta z trasą domyślną (pierwsza). Każde polecenie zmieniające zaczyna się od `sprawdz &&`. **[serwer]**:

```
sprawdz && sudo nmcli connection add type ethernet con-name hostonly ifname "$IF" \
  connection.autoconnect-priority 100 ipv4.method manual ipv4.addresses 192.168.56.10/24 \
  ipv4.never-default yes ipv6.method disabled
```

**[klient]**, tylko jeśli jego pierwsza karta to `enp0s3` (inaczej pomiń, dodasz w 4.2):

```
sprawdz && sudo nmcli connection add type ethernet con-name hostonly ifname "$IF" \
  connection.autoconnect-priority 100 ipv4.method manual ipv4.addresses 192.168.56.20/24 \
  ipv4.never-default yes ipv6.method disabled
```

Profil ma jeden adres, brak bramy i DNS; `never-default` zabrania mu zostać trasą domyślną; IPv6 wyłączone tylko tu. Oczekiwane: `Connection 'hostonly' (...) successfully added.` Sprawdzenie, że nic się nie zmieniło:

```
nmcli -f NAME,DEVICE,STATE con show
ip route show default | diff - ~/default-before.txt && echo "trasa domyślna bez zmian"
```

Oczekiwane na serwerze: `Wired connection 1  enp0s3  activated`, `hostonly  --` (bez stanu, karty jeszcze nie ma), `lo ... activated`, `trasa domyślna bez zmian`. **Cofnięcie** (można dwa razy): `sudo nmcli connection delete hostonly || echo "profil już usunięty"`

1.4. **[serwer, klient]** Wyłącz poprawnie: `sudo systemctl poweroff`. **[host]** Zrób migawkę każdej VM (Snapshots, Take, nazwa `przed-host-only`) albo z PowerShella na hoście Windows (VM nazywają się `BUS-server` i `BUS-client`):

```
& "C:\Program Files\Oracle\VirtualBox\VBoxManage.exe" snapshot BUS-server take przed-host-only
& "C:\Program Files\Oracle\VirtualBox\VBoxManage.exe" snapshot BUS-client take przed-host-only
```

Sprawdzenie (oczekiwane: na liście migawka `przed-host-only` każdej VM):

```
& "C:\Program Files\Oracle\VirtualBox\VBoxManage.exe" snapshot BUS-server list
& "C:\Program Files\Oracle\VirtualBox\VBoxManage.exe" snapshot BUS-client list
```

Operator `&` jest potrzebny, bo ścieżka jest w cudzysłowie: bez niego PowerShell czyta ją jako napis, nie jako program. Na hoście Linux lub macOS wystarczy `VBoxManage snapshot BUS-server take przed-host-only` (i tak samo `list`). Przywrócenie migawki cofnęłoby też pliki zapisane później, razem z repozytorium, więc wycofuj zmiany poleceniami cofnięcia, a migawkę tylko w ostateczności.

## 2. Sieć host-only w VirtualBox [host]

- **2.1.** Menu Tools (lewy panel), **Network**, karta **Host-only Networks** (wersja 7.x; w 6.x: File, Host Network Manager). Jeśli sieć `192.168.56.1/24` już jest i nic innego jej nie używa, użyj jej; inaczej **Create**.
- **2.2.** Properties. Windows i Linux: karta Adapter, ręcznie `192.168.56.1` i maska `255.255.255.0`. Nowszy macOS ma *sieć* host-only: maska `255.255.255.0`, zakres `192.168.56.1` do `192.168.56.254`, host dostaje najniższy adres zakresu.
- **2.3.** Karta **DHCP Server**: odznacz "Enable Server" (domyślnie włączony). Powód: adresy mają być dokładnie `.10` i `.20`, a dzierżawa mogłaby przynieść bramę i DNS na kartę, która nie może ruszyć trasy domyślnej.
- **2.4.** Host Linux lub macOS dopuszcza domyślnie tylko `192.168.56.0/21`, więc `/24` pasuje, chyba że istnieje `/etc/vbox/networks.conf` bez tego zakresu (`cat /etc/vbox/networks.conf`; brak pliku jest dobry, inaczej dopisz `* 192.168.56.0/24`). Sprawdź adres hosta, ma być `192.168.56.1`. Linux: `ip -br addr | grep 192.168.56.`. Windows (cmd lub PowerShell): `ipconfig | findstr 192.168.56.`. macOS: `ifconfig | grep 192.168.56.`.

## 3. Druga karta w obu VM [host]

- **3.1.** Dla każdej wyłączonej VM: Settings, Network, **Adapter 2**: "Enable Network Adapter", "Attached to" **Host-only Adapter** (macOS: **Host-only Network**), "Name" sieć z kroku 2, **ta sama w obu VM**. W "Advanced" "Cable Connected" zaznaczone; zapisz "MAC Address". **Adaptera 1 nie ruszaj.** Oczekiwane: w szczegółach VM są Adapter 1 (dotychczasowy tryb) i Adapter 2 (Host-only).
- **3.2.** Cztery MAC-i (dwie karty w dwóch VM) muszą być różne. VirtualBox losuje je przy włączeniu karty, więc grozi to tylko klonowi z zachowanymi MAC-ami. Z klona liczą się jeszcze nazwa hosta i machine-id (krok 8 pokazuje oba; klucze SSH hosta nie mają tu znaczenia). Jeśli identyczne, na **[kliencie]** (nietestowane): `sudo hostnamectl set-hostname BUS-client; sudo rm /etc/machine-id; sudo systemd-machine-id-setup; sudo reboot`. Potem włącz obie maszyny.

## 4. Po starcie: nazwa karty i adres

4.1. **[serwer, klient]** Znajdź nową kartę:

```
ip -br link
ip -4 -br addr
```

Oczekiwane na serwerze: obok `lo` i `enp0s3` jest trzecia karta, np. `enp0s8`, z MAC-iem z kroku 3.1. Pierwsze polecenie ją pokazuje, drugie nie (brak IPv4 dowodzi, że DHCP jest wyłączony; `192.168.56.1xx` oznacza włączony, krok 2.3).

**Awaria: SSH do serwera milczy po starcie.** W oknie VirtualBox serwera zaloguj się i wpisz `sudo nmcli connection up "Wired connection 1" ifname enp0s3` (przy aktywacji na konkretnej karcie `nmcli` wymaga `ifname`). Potem idź do 4.2: najpewniej nowa karta nie nazywa się `enp0s8`.

4.2. **[serwer, klient]** Wklej ponownie `IF=` i `sprawdz()` z 1.3, ustaw `IF` na nazwę z 4.1 (może być ta sama) i uruchom:

```
sprawdz && sudo nmcli connection modify hostonly connection.interface-name "$IF"
sprawdz && sudo nmcli connection up hostonly
```

Oczekiwane: `Connection successfully activated`. Brak profilu `hostonly` (pominięty na kliencie): dodaj go poleceniem z 1.3 z właściwym `IF`.

4.3. **[serwer, klient]** Sprawdzenie zbiorcze:

```
ip -br addr
ip route
ip route show default | diff - ~/default-before.txt && echo "trasa domyślna bez zmian"
nmcli -f NAME,DEVICE,STATE con show
```

Oczekiwane na serwerze: `enp0s3` z adresem z 1.2, `enp0s8 UP 192.168.56.10/24` (bez IPv6), w trasach dwie dotychczasowe linie i nowa `192.168.56.0/24 dev enp0s8 proto kernel scope link src 192.168.56.10 metric 10x` (metryka może być inna), `trasa domyślna bez zmian`, `hostonly  enp0s8  activated` obok `Wired connection 1  enp0s3  activated`. Jeśli NetworkManager mimo to założył `Wired connection 2` na nowej karcie, usuń ją: `sudo nmcli connection delete "Wired connection 2"`. **Nigdy** `Wired connection 1`.

## 5. Dowód bez naszego kodu

5.1. Ping w obie strony. **[serwer]**: `ping -c 3 192.168.56.20; ip route get 192.168.56.20`. **[klient]**: `ping -c 3 192.168.56.10; ip route get 192.168.56.10`. Oczekiwane: `3 packets transmitted, 3 received, 0% packet loss` i trasa `dev enp0s8 src 192.168.56.10` (przed konfiguracją było `via 192.168.1.1 dev enp0s3`).

5.2. Jedno połączenie TCP na port 8443. Najpierw **[serwer]** (czeka na klienta), potem **[klient]**:

```
python3 -c 'import socket; s=socket.create_server(("192.168.56.10",8443)); print("czekam...",flush=True); c,a=s.accept(); print("połączenie od",a[0]); c.sendall(b"BUS-OK\n"); c.close()'
```

```
python3 -c 'import socket; s=socket.create_connection(("192.168.56.10",8443),timeout=5); print("odpowiedź serwera:",s.recv(16))'
```

Oczekiwane: `odpowiedź serwera: b'BUS-OK\n'` i `połączenie od 192.168.56.20`. Serwer obsługuje jedno połączenie; przed powtórką uruchom go od nowa. Klient bez `python3`: `timeout 5 bash -c 'exec 3<>/dev/tcp/192.168.56.10/8443; head -c 7 <&3'` (oczekiwane `BUS-OK`).

5.3. **[host]** SSH starym (adres z 1.2) i nowym adresem; oba mają wypisać `BUS-server`:

```
ssh beton@192.168.1.33 hostname
ssh beton@192.168.56.10 hostname
```

Przy pierwszym połączeniu z `192.168.56.10` odpowiedz `yes` na pytanie o odcisk (ta sama maszyna, sshd słucha na wszystkich adresach).

5.4. **[klient]** TUN da się utworzyć i usunąć:

```
ls -l /dev/net/tun
sudo ip tuntap add dev t09 mode tun
ip -br link show t09
sudo ip tuntap del dev t09 mode tun
ip -br link show t09
```

Oczekiwane: `crw-rw-rw- 1 root root 10, 200 ...`, `t09  DOWN  <POINTOPOINT,MULTICAST,NOARP>`, na końcu `Device "t09" does not exist.` (sukces). Brak `/dev/net/tun`: `sudo modprobe tun`.

5.5. **[serwer, klient]** Zegary, bo certyfikaty zależą od czasu (nasze są ważne od doby wstecz: kilka minut różnicy nie szkodzi, doba tak). Uruchom `date -u '+%Y-%m-%d %H:%M:%S UTC'; timedatectl | grep -E 'System clock|NTP service'` na obu. Oczekiwane: różnica najwyżej kilka sekund; `System clock synchronized: yes` (bez internetu może być `no`). Jeśli większa: z internetem `sudo timedatectl set-ntp true` i minuta czekania; bez internetu na kliencie `sudo timedatectl set-ntp false; sudo date -u -s 'RRRR-MM-DD GG:MM:SS'` z czasem UTC z serwera.

5.6. Zrestartuj obie maszyny (`sudo reboot`, sesja SSH się przerwie), poczekaj minutę, powtórz 5.1 i 4.3. Oczekiwane: te same wyniki, czyli konfiguracja jest trwała, a pierwsza karta wraca z adresem (może innym).

## 6. To samo bez Wi-Fi lub kabla hosta

Host-only nie potrzebuje fizycznej karty hosta (podręcznik VirtualBox), więc sieć uczelni nie powinna mu szkodzić.

- **6.1.** **[host]** Otwórz drugą sesję SSH do `192.168.56.10` i zostaw ją.
- **6.2.** **[host]** Wyłącz Wi-Fi albo wyjmij kabel. Karta mostkowana serwera traci łączność: stara sesja (`192.168.1.33`) zawiesi się, a serwer straci dostęp do internetu. To oczekiwane.
- **6.3.** Przez sesję z 6.1 powtórz 5.1, 5.2, 5.4, a z **[host]** w nowym oknie `ssh beton@192.168.56.10 hostname`. Oczekiwane: jak wcześniej (5.5 pomiń, bez internetu NTP nie działa).
- **6.4.** **[host]** Włącz Wi-Fi. Opcjonalnie połącz host z hotspotem telefonu i sprawdź `ip -br addr show enp0s3` oraz `ping -c 3 192.168.56.20`. Karta mostkowana bez adresu po kilku minutach: zrestartuj tę VM.

**Gotowe, gdy:** ping w obie strony 0% strat; TCP 8443 odpowiada `BUS-OK`; SSH działa starym i nowym adresem; trasa domyślna bez zmian na obu VM; TUN powstaje i znika na kliencie; zegary zgodne; to samo po restarcie i bez Wi-Fi; wynik kroku 8 wysłany. Kryterium T09: `ping -c3 192.168.56.10` z klienta odpowiada, a `ip -br addr show enp0s3` na serwerze jest bez zmian.

## 7. Objawy

| Objaw | Przyczyna | Co zrobić |
| :- | :- | :- |
| `ip -br link` nie pokazuje nowej karty | Adapter 2 wyłączony albo włączony przy działającej VM | Wyłącz VM, włącz Adapter 2 (3.1), uruchom |
| Nowa karta: `NO-CARRIER` | "Cable Connected" odznaczone | Zaznacz w Adapter 2, Advanced |
| Nowa karta ma `192.168.56.1xx` | DHCP w VirtualBox włączony | Krok 2.3, restart VM |
| SSH do serwera milczy po starcie | `Wired connection 1` trafił na nową kartę | Ramka "Awaria" w 4.1 |
| `hostonly` ma urządzenie `--` po starcie | Nazwa karty inna niż w `ifname` | Krok 4.2 |
| Ping: `Destination Host Unreachable` lub `Network is unreachable` | Druga VM bez adresu, w innej sieci host-only, albo ten sam adres na obu | `ip -br addr` na obu; to samo "Name" w Adapter 2 (3.1) |
| Ping działa, TCP: `ConnectionRefusedError` lub `TimeoutError` | Nikt nie słucha (serwer pierwszy) albo zapora serwera | `ss -ltn \| grep 8443`; `sudo nft list ruleset` (pusty lub zezwala) |
| Zegary różnią się o ponad minutę | Brak NTP albo VM wstrzymana (Save State) | Krok 5.5 |

## 8. Co odesłać

Ten sam blok na obu VM (tylko odczyt, bez haseł i kluczy; wynik zawiera adresy i MAC-i):

```
echo "== system"; grep -E '^(PRETTY_NAME|VERSION_ID)=' /etc/os-release; uname -srm; hostname; sha256sum /etc/machine-id | cut -c1-8
echo "== python"; python3 --version; python3 -c 'import ssl; print(ssl.OPENSSL_VERSION)'; python3 -m venv --help >/dev/null 2>&1 && echo "venv: jest" || echo "venv: brak"
echo "== zasoby"; nproc; free -m | awk 'NR==2{print $2" MB RAM"}'; df -h / | awk 'NR==2{print $4" wolne na /"}'
echo "== sieć"; ip -br link; ip -br addr; ip route; ls -l /dev/net/tun
echo "== zarządca sieci"; for s in NetworkManager systemd-networkd networking; do echo "$s: $(systemctl is-active $s)"; done; nmcli -t -f DEVICE,TYPE,STATE,CONNECTION dev 2>&1; ls /etc/netplan 2>&1
echo "== czas"; timedatectl | grep -E 'System clock|NTP service'; date -u
echo "== pulpit i narzędzia"; systemctl get-default; ls /usr/share/xsessions /usr/share/wayland-sessions 2>&1; command -v wireshark tshark tcpdump ping ssh iperf3
echo "== sudo"; sudo -n true 2>/dev/null && echo "sudo bez hasła: tak" || echo "sudo bez hasła: nie (to nie błąd)"
```

Dopisz z **[host]**: system hosta i wersję VirtualBox (Help, About), tryb Adaptera 1 klienta (NAT czy mostkowany), czy klient jest klonem serwera.

## Dodatek A: klient bez NetworkManagera (ifupdown)

Dla klienta, którego pierwsza karta nie jest zarządzana przez `nmcli`, ma wpis `iface` w `/etc/network/interfaces`, a plik zawiera `source /etc/network/interfaces.d/*` (`grep -n -E '^(source|iface)' /etc/network/interfaces`). Tu nie ma konkurencji profili, więc wpis robisz po starcie, po ustawieniu `IF` i `sprawdz()` z 1.3. **[klient]**:

```
sprawdz && printf 'auto %s\niface %s inet static\n    address 192.168.56.20/24\n' "$IF" "$IF" | sudo tee /etc/network/interfaces.d/hostonly
sprawdz && sudo ifup "$IF"
```

Bez linii `gateway`: `ifup --no-act` pokazał tylko `ip addr add 192.168.56.20/255.255.255.0 ... dev enp0s8` i `ip link set dev enp0s8 up`. Dalej 4.3 i krok 5. **Cofnięcie** (można dwa razy; `ifdown` przy drugim razie tylko napisze, że karta nie jest skonfigurowana):

```
sprawdz && sudo ifdown "$IF"; sudo rm -f /etc/network/interfaces.d/hostonly
```

Jest `/etc/netplan` i brak `nmcli` (np. Ubuntu Server): nie mamy sprawdzonej instrukcji; nic nie zmieniaj, wyślij wynik kroku 8.

## Źródła

- [Podręcznik VirtualBox 7.1, Virtual Networking](https://docs.oracle.com/en/virtualization/virtualbox/7.1/user/networkingdetails.html) (i [7.0](https://docs.oracle.com/en/virtualization/virtualbox/7.0/user/networkingdetails.html)): host-only bez fizycznej karty hosta; Tools, Network, Host-Only Networks, karty Adapter i DHCP Server; DHCP domyślnie włączony; na Linux i macOS domyślnie tylko `192.168.56.0/21`, reszta przez `/etc/vbox/networks.conf`; nowszy macOS: sieć host-only z maską i zakresem, host dostaje najniższy adres.
- Priorytet profili i `ifname`: strony man `nm-settings-nmcli(5)` i `nmcli(1)` (NetworkManager 1.52.1 na serwerze). Ścieżka File, Host Network Manager (6.x): [poradnik uczelniany](https://carleton.ca/scs/2024/creating-a-new-host-only-adapter-in-virtualbox/), nie podręcznik.
- Z pamięci, bez źródła: menu Settings, Network, Adapter 2; włączanie karty tylko przy wyłączonej VM; losowanie MAC-a; numeracja slotów PCI (stąd `enp0s8`); podpolecenie `VBoxManage snapshot` (wywołanie z operatorem `&` w PowerShell potwierdzono 2026-12-22 dla `controlvm`, `evidence/2026-12-22-t24-cable-cut/raw/host-powershell.txt`, ale nie dla `snapshot`); polecenia hosta Windows i macOS; naprawa klona.
