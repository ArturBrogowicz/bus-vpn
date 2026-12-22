# Pokaz na żywo: skrypt dla autorów (T24b)

**Dla kogo:** Artur Brogowicz i Paweł Dobrosielski. **Cel:** pokaz aplikacji prowadzącemu (20 pkt): VPN na dwóch maszynach wirtualnych, od wyłączonych maszyn do końca, bez niczyjej pomocy. **Czas:** 10 minut (D38). Termin i długość pokazu nie są znane, 10 minut to założenie. Zasada projektu: mniejszy pokaz, który zawsze działa, jest lepszy od większego, który czasem zawodzi. Dlatego sekcja 5 mówi, co ciąć i co dodać.

**Stan dokumentu: gotowy do pierwszej próby od zimnego startu (T24).** Żaden krok nie był jeszcze wykonany na dwóch maszynach w tej kolejności. Na dwóch VM zapisano dotąd dwa przebiegi pomiarowe T23 (`evidence/2026-12-21-t23-two-machines/`) i jeden test odcięcia kabla z 2026-12-22 (`evidence/2026-12-22-t24-cable-cut/`, etap E). Pierwsza ręczna instalacja klienta (ping, `curl`, Ctrl+C) odbyła się wcześniej, ale nie ma jej zapisu w `evidence/`, więc nie służy tu za źródło. Wszystko inne jest oczekiwane i oznaczone, patrz legenda. Dwie próby od zimnego startu wypełniają tabelę w sekcji 8 i zamykają znaczniki z sekcji 9.

**Co próba 1 musi jeszcze potwierdzić** (lista pełna: sekcja 9; odcięcie kabla zmierzono tylko raz, więc jego wartości są wynikiem jednego przebiegu):

- Wireshark w sesji graficznej klienta przechwytuje na `enp0s8` jako zwykły użytkownik (uprawnień nie potwierdza żaden zapis w `evidence/`) [DP-2].
- Moment przywrócenia kabla w etapie E i powrót klienta po około 13 s [DP-20], z którego adresu przychodzi ponowna sesja [DP-21] i którędy idą próby podczas przerwy [DP-22].
- Podczas przerwy `tcpdump` na wszystkich kartach (K3) nie widzi jawnego ICMP poza `tun0`. Test z 2026-12-22 tego nie sprawdzał [DP-23].
- Czasy kroków i całości, limit 10:00 [DP-16].

Etapy pokazu to porządek tego dokumentu, nie numeracja z D38:

| Etap | Treść | Numer w D38 |
| :- | :- | :- |
| A | Rdzeń: tunel działa, Wireshark na `enp0s8` i `tun0` | 1 |
| B | Handshake odszyfrowany logiem kluczy | 2 |
| C | Odrzucone certyfikaty `expired` i `rogue-ca` | 5 |
| D | Unieważnienie na żywo | 3 |
| E | Przerwa łącza | 4 |

Kolejność wynika z narracji (działa, jak jest chronione, kogo odrzuca, co z już zaakceptowanym, co przy awarii sieci) i z ryzyka: najbardziej zawodny etap (E, VirtualBox i zachowanie sieci gościa, w jednym teście zadziałał, ale nie był jeszcze w pełnym przebiegu) jest ostatni, więc jego utrata nic nie psuje.

## Legenda znaczników

| Znacznik | Znaczenie |
| :- | :- |
| **[zapis: plik]** | Dosłowny cytat z rzeczywistego przebiegu na dwóch VM, z pliku w `evidence/` (ścieżka przy znaczniku). Źródłem są przebiegi T23 (`evidence/2026-12-21-t23-two-machines/`) i test odcięcia kabla z 2026-12-22 (`evidence/2026-12-22-t24-cable-cut/`). Linia, której nie ma w żadnym pliku `evidence/`, nie dostaje tego znacznika: jest oznaczona **[z kodu]** albo **[DP-n]** |
| **[z kodu: plik]** | Tekst wynika z kodu lub z testu w laboratorium (przestrzenie nazw, jedna VM). Nie widziano go na dwóch maszynach |
| **[DP-n]** | Do potwierdzenia na próbie. Numer odsyła do listy w sekcji 9. Dopóki nie potwierdzono, to oczekiwanie, nie fakt. Jednorazowy test z 2026-12-22 zamknął część punktów (oznaczone w sekcji 9), ale nie zastępuje próby od zimnego startu |

Liczby z laboratorium są zawsze podpisane "laboratorium (przestrzenie nazw, jedna VM)", a z dwóch maszyn "dwie VM". "Dwie VM" znaczy: dwie maszyny VirtualBox na jednym laptopie, sieć host-only 192.168.56.0/24. To nie jest sieć fizyczna, a obie VM dzielą procesory laptopa (`evidence/2026-12-21-t23-two-machines/README.md`).

## 1. Cel, role, ekrany, plan czasowy

### 1.1 Role (D27)

| Autor | Mówi | Pisze (klawiatura) |
| :- | :- | :- |
| Artur | wstęp, Wireshark i TLS w etapie A (A7, A8), etapy B, C, D, zakończenie | etapy B, C, D oraz Wireshark w A7 i A8 |
| Paweł | TUN, routing, ramki, pomiary: etap A (A1 do A6) i etap E | etapy A (A1 do A6) i E |

Autor, który nie pisze, pilnuje zegara (punkty kontrolne w 1.4), czyta na głos nazwę przed Enterem w D2 (unieważnienia nie da się cofnąć) i przejmuje, gdy krok zawodzi dłużej niż 30 s (reguła w sekcji 4). Osoba przy klawiaturze zmienia się dwa razy: między A6 i A7 (Paweł oddaje Arturowi) oraz między D4 i E1 (Artur oddaje Pawłowi). Przy jednym laptopie to po kilka sekund [DP-15].

### 1.2 Ekrany

Sprzęt (D39): jeden laptop z Windows jest hostem VirtualBox (maszyny `BUS-server` i `BUS-client`) i jest podłączony do rzutnika; autorzy siedzą przy nim na zmianę. Układ ekranów, rozdzielczość rzutnika i czcionki ustala próba 1 [DP-15]. Założenie: okno VM klienta w trybie okna, nie pełnoekranowo, a obok dwa terminale hosta z SSH do serwera i okno PowerShell (VB). Czcionki powiększone (terminal VM: Ctrl+Shift+plus, Wireshark: View, Zoom In; terminale hosta ustawić przed próbą).

| Okno | Gdzie | Zawartość |
| :- | :- | :- |
| S1 | host (Windows), terminal, `ssh beton@192.168.56.10` | dziennik serwera na żywo |
| S2 | host (Windows), terminal, `ssh beton@192.168.56.10` | polecenia na serwerze (start, unieważnienie) |
| VB | host (Windows), PowerShell | tylko etap E: `VBoxManage controlvm BUS-client setlinkstate2 off` i `on` (D39; polecenia w 2.2, punkt 13) |
| K1 | VM klienta, terminal | program klienta (zajęty, gdy klient działa) |
| K2 | VM klienta, terminal | pojedyncze polecenia: `curl`, `ping`, `ip route get` |
| K3 | VM klienta, terminal | `tcpdump` |
| WS | VM klienta, Wireshark | przechwytywanie na `enp0s8` (karta host-only, ruch do serwera) |

### 1.3 Gdzie co leży (do wglądu przy awarii)

| Co | Gdzie |
| :- | :- |
| Repozytorium na serwerze | `/home/beton/VPN-TLS-server/bus-vpn` |
| Program klienta | `/opt/busvpn/venv/bin/busvpn`, konfiguracja `/etc/busvpn/client.toml` |
| Tożsamości demo na kliencie | `/etc/busvpn/demo/NAZWA.chain.crt` i `NAZWA.key` dla `demo-revoke`, `expired`, `rogue-ca` |
| Własna tożsamość klienta | `bus-client` (przez `client.toml`) |
| Adresy | serwer `192.168.56.10:8443`, klient `192.168.56.20`, tunel `10.10.10.0/24` (serwer `.1`, klient `.2`), strona w sieci prywatnej `10.10.20.2` |
| Karta host-only | VirtualBox: Adapter 2, w gościach `enp0s8`. Karta mostkowana (Adapter 1, `enp0s3`) niesie SSH i trasę domyślną |
| Host | laptop z Windows, VirtualBox w `C:\Program Files\Oracle\VirtualBox\`, maszyny `BUS-server` i `BUS-client` (D39) |
| Profil NetworkManagera karty host-only | `hostonly` (na kliencie; dziennik NetworkManagera z 2026-12-22 wymienia `auto-activating connection 'hostonly'`) |

### 1.4 Plan czasowy i punkty kontrolne

Plan wypełnia 10:00 bez zapasu, poza zakończeniem (E6), które można skrócić z 0:50 do 0:20. Czasy kroków są założeniem do zmierzenia na próbie [DP-16].

| Etap | Od | Czas | Mówi | Pisze |
| :- | :- | :- | :- | :- |
| Z0 Wstęp | 0:00 | 0:20 | Artur | nikt |
| A Rdzeń | 0:20 | 2:40 | Paweł (A1 do A6), Artur (A7, A8) | Paweł, od A7 Artur |
| B Handshake z logiem kluczy | 3:00 | 2:20 | Artur | Artur |
| C Odrzucone certyfikaty | 5:20 | 1:00 | Artur | Artur |
| D Unieważnienie | 6:20 | 1:40 | Artur | Artur |
| E Przerwa łącza | 8:00 | 2:00 | Paweł | Paweł |

| Punkt kontrolny | Jeśli zegar pokazuje więcej niż | Zrób |
| :- | :- | :- |
| początek B (3:00) | 3:45 | pomiń etap B w całości, od razu C |
| początek C (5:20) | 6:00 | tylko `expired` (C1) |
| początek D (6:20) | 7:00 | pomiń D4 (powrót `bus-client`); E1 zaczyna się od startu `bus-client` (polecenie z A3) |
| początek E (8:00) | 8:30 | nie komentuj E3, przywróć kabel według cue z E4 i skróć zakończenie E6 do 0:20, albo pomiń etap E |

Plan wewnątrz etapu E (czasy obliczone z godzin w `evidence/2026-12-22-t24-cable-cut/raw/client-terminal1.txt`, liczone od odcięcia, czyli od ostatniej ramki; model w `evidence/2026-12-22-t24-cable-cut/README.md`, sekcja 9; do potwierdzenia [DP-20]): odcięcie 8:10, `connection lost` około 8:25, przywrócenie kabla około 8:35 (około 10 s po `connection lost`), najpóźniej zaraz po `attempt 1 failed` (około 8:36), powrót około 8:38, zakończenie E6 od 9:10 (0:50). To mieści się w 2:00 etapu. Klient wraca przy pierwszej próbie, która zaczyna się po powrocie adresu karty. Próby zaczynają się 16, 28, 42, 60 i 86 s po odcięciu (8:26, 8:38, 8:52, 9:10, 9:36). Jeśli okno przed próbą 2 zostanie ominięte, powrót wypada około 8:52, a po przywróceniu później niż 8:52 około 9:10. Wtedy zakończenie E6 skraca się do 0:20: czas zabieramy z zakończenia, nie z innych etapów.

## 2. Przygotowanie

### 2.1 Dzień przed (raz, po ostatniej próbie)

1. **Przywróć `demo-revoke`**, jeśli ostatnia próba go unieważniła: `deploy/demo-bundle.sh` na serwerze, `install-demo.sh` na kliencie. Dokładnie jak w `deploy/klient.md`, rozdział 6 (6.1, 6.2, 6.5, 6.6, 6.7). Skrypt wypisuje `demo-revoke: kept` albo `demo-revoke: re-issued (the old one was revoked)`. Nie trzeba restartować serwera ani wystawiać nowej CRL.
2. **Sprawdź ważność obu list CRL na serwerze.** Lista pośredniego CA wygasa po 30 dniach od ostatniego unieważnienia, a wygasła CRL odrzuca **wszystkich** klientów. Bieżąca lista pośredniego CA wygasa **2027-01-18**, sześć dni po 12 stycznia i na dzień przed 19 stycznia (drugi możliwy termin prezentacji). Każde uruchomienie `deploy/publish-crl.sh` (też na próbie) odnawia ją o 30 dni, ale sprawdzenie zostaje:

   ```
   cd /home/beton/VPN-TLS-server/bus-vpn
   ```

   ```
   openssl storeutl -noout -text -crls /etc/busvpn/crls.pem | grep -E 'Issuer:|Next Update'
   ```

   Oczekiwane, stan z 2026-12-21 (odczyt wykonany przy pisaniu tego dokumentu, nie zapisany w `evidence/`):

   ```
           Issuer: O=BUS TLS VPN lab, CN=BUS VPN Root CA
           Next Update: Dec 19 12:54:48 2027 GMT
           Issuer: O=BUS TLS VPN lab, CN=BUS VPN Intermediate CA
           Next Update: Jan 18 12:54:48 2027 GMT
   ```

   Warunek: obie daty co najmniej 3 dni po dniu pokazu. **Nie używaj** `openssl crl -in ... -noout -nextupdate`: czyta tylko pierwszą listę w pliku (główne CA, 2027-12-19) i nie pokazuje tej, która wygasa pierwsza. Jeśli warunek nie jest spełniony: `scripts/pki/refresh-crl.sh pki --root-pass-file pki/root-ca.pass`, potem `sudo -n deploy/deploy-server.sh` (zatrzymuje usługi i niczego nie uruchamia, `deploy/server.md`).

   ```
   cmp pki/crls.pem /etc/busvpn/crls.pem && echo identical
   ```

   Oczekiwane: `identical` (lista w `pki/` i zainstalowana są te same).
3. **Sprawdź też** ważność certyfikatu serwera i `bus-client` (każdy po dacie pokazu): `openssl x509 -in /etc/busvpn/server.chain.crt -noout -enddate` (oczekiwane: `notAfter` w grudniu 2027, bo certyfikat serwera ma 365 dni), `bus-client`: ważny do 2027-06-19 (D37).
4. **Wireshark: uprawnienia do przechwytywania** na kliencie (jeśli próba pokaże błąd, napraw dzień przed, nie w dniu pokazu) [DP-2]. Stan: skrypt `install-client.sh --wireshark` działa z `DEBIAN_FRONTEND=noninteractive`, więc pytanie o przechwytywanie przez zwykłych użytkowników dostało odpowiedź domyślną ("nie"). Dlatego 2026-12-21 (D39) wykonano `sudo dpkg-reconfigure wireshark-common` (odpowiedź Yes) i dodano użytkownika `beton` do grupy `wireshark`. Czy po tym `id -nG` przez SSH wymienia `wireshark`, a `dumpcap -D` wymienia `enp0s8` bez roota, nie ma zapisu w `evidence/`: konfigurację opisuje D39, wynik trzeba potwierdzić na próbie [DP-2]. Sesja graficzna w VM klienta dostaje grupę dopiero po nowym logowaniu; zimny start z 2.2, punkt 1 to załatwia. Sprawdź w terminalu K2 sesji graficznej (nie przez SSH):

   ```
   id -nG
   ```

   Oczekiwane: lista grup zawiera `wireshark`.

   ```
   dumpcap -D
   ```

   Oczekiwane: lista interfejsów z `enp0s8`, bez `sudo`. **DP-2: nie potwierdzone żadnym zapisem; uprawnienia i przechwytywanie z okna Wiresharka w sesji graficznej zobaczymy na próbie 1.** Przy braku uprawnień w sesji graficznej: wylogowanie i zalogowanie w VM klienta; gdyby grupy nadal nie było, `sudo usermod -aG wireshark "$USER"` i znów nowe logowanie. Plan B, tylko jeśli to zawiedzie: `sudo wireshark ...`. Kompromis: Wireshark z interfejsem graficznym jako root przetwarza dane z sieci z uprawnieniami roota i pod GNOME/Wayland jest zawodny (D39). W izolowanym laboratorium z jednym zaufanym peerem to akceptowalne, w systemie produkcyjnym nie: właściwy sposób to `dumpcap` z uprawnieniami i grupa `wireshark`. Plan B bez GUI: `sudo tcpdump -ni enp0s8 -c 20 tcp port 8443` (jak w "Wspólne" w sekcji 4).

### 2.2 T-30 minut: stan maszyn

Kolejność: serwer pierwszy, potem klient. Wszystko poniżej bez uruchamiania VPN.

1. **[host]** Uruchom VM serwera (`BUS-server`) i VM klienta (`BUS-client`). Zaloguj się na pulpicie klienta. Wyłącz blokadę ekranu i wygaszacz w VM klienta (pulpit, bezczynność przez kilka minut przed pokazem to realne ryzyko) [DP-14].
2. **[host]** Otwórz S1 i S2 (SSH na serwer), w S2 przejdź do repozytorium:

   ```
   ssh beton@192.168.56.10
   ```

   ```
   cd /home/beton/VPN-TLS-server/bus-vpn
   ```

3. **Zegary na obu maszynach.** Różnica najwyżej kilka sekund (certyfikaty są ważne od doby wstecz, więc kilka minut nie szkodzi, doba tak; `deploy/virtualbox.md`, 5.5):

   ```
   date -u '+%Y-%m-%d %H:%M:%S UTC'; timedatectl | grep -E 'System clock|NTP service'
   ```

   Oczekiwane: `System clock synchronized: yes`. Przy różnicy większej niż minuta napraw według `deploy/virtualbox.md` 5.5.
4. **Serwer zatrzymany** (uruchomienie jest częścią pokazu, krok A2):

   ```
   systemctl is-active busvpn-server.service busvpn-lan.service
   ```

   Oczekiwane: dwa razy `inactive` (taki wynik dał ten sam wiersz 2026-12-21, przed pisaniem dokumentu, bez zapisu w `evidence/`).
5. **Klient czysty** (na VM klienta, K2): bez tunelu i bez działającego klienta (klient uruchomiony dwa razy wypycha sam siebie, kod wyjścia 4):

   ```
   ip -br link show tun0
   ```

   Oczekiwane: `Device "tun0" does not exist.` Że `tun0` nie istnieje przed startem, potwierdza **[zapis: evidence/2026-12-21-t23-two-machines/runs/two-vms-2/client/verdicts.txt, C0: "tun0 does not exist"]**. Dosłowne zdanie polecenia `ip` nie ma zapisu w `evidence/`.

   ```
   pgrep -af 'busvpn client'
   ```

   Oczekiwane: brak wyjścia. Gdy coś jest, zatrzymaj to Ctrl+C w jego terminalu albo `sudo pkill -f 'busvpn client'`.

   ```
   ip -br addr show enp0s8
   ```

   Oczekiwane: `192.168.56.20/24` na `enp0s8`. Potem `ping -c 3 192.168.56.10`: 0% strat.
6. **Tożsamości na kliencie:**

   ```
   sudo ls -l /etc/busvpn/demo
   ```

   Oczekiwane: sześć plików (trzy `*.chain.crt` z `-rw-r--r--`, trzy `*.key` z `-rw-------`) **[z kodu: deploy/klient.md, 6.3]**.

   ```
   for n in demo-revoke expired rogue-ca; do echo "== $n"; sudo openssl x509 -in /etc/busvpn/demo/$n.chain.crt -noout -subject -enddate; done
   ```

   Oczekiwane: `demo-revoke` z `notAfter` po dniu pokazu; `expired` z `notAfter` w przeszłości (to jest zamierzone); `rogue-ca` z `CN=client1` (to nazwa certyfikatu, `rogue-ca` to tylko nazwa pliku). W `pki/bad/` na serwerze: `expired` wygasł 2026-12-09, `rogue-ca` jest ważny do 2027-06-17 [DP-8].
7. **`demo-revoke` nie jest unieważniony.** Pewny dowód daje próba na sucho w 2.3. Szybka kontrola bez sesji: `deploy/demo-bundle.sh` na serwerze sprawdza przed pakowaniem, że `demo-revoke` przechodzi weryfikację z aktualną CRL, i pisze `demo-revoke: kept`. Przy `re-issued` zainstaluj nowy na kliencie (`deploy/klient.md`, 6.2). Po kontroli usuń tar z kluczami: `rm ~/busvpn-bundles/busvpn-demo.tar`.
8. **Katalog na log kluczy** (K2). Nowy, prywatny, plik utworzony przez użytkownika, a nie przez roota. Klient działa jako root i bez tego utworzyłby plik z właścicielem root, trybem 0600, którego Wireshark działający jako zwykły użytkownik nie przeczyta [DP-5]:

   ```
   (umask 077; mkdir ~/keylog-demo && : > ~/keylog-demo/tls.keys)
   ```

   ```
   ls -ld ~/keylog-demo; ls -l ~/keylog-demo
   ```

   Oczekiwane: `drwx------` dla katalogu, `-rw-------` i rozmiar 0 dla pliku. Klient odmawia pliku dostępnego dla grupy lub innych (komunikat z `tls.py`: "already exists and is accessible to group or others").
9. **Wireshark** na kliencie, uruchomiony z K2, przechwytywanie od razu na `enp0s8` [DP-3]:

   ```
   wireshark -i enp0s8 -k -d tcp.port==8443,tls >/dev/null 2>&1 &
   ```

   `-d tcp.port==8443,tls` wymusza dekodowanie portu 8443 jako TLS (jak w `evidence/2026-12-21-t19-captures/README.md`). Plan B: Analyze, Decode As, port TCP 8443 na TLS. Sprawdź, że w Edit, Preferences, Protocols, TLS pole "(Pre)-Master-Secret log filename" jest **puste**. Tuż przed pokazem: Capture, Restart (Ctrl+R), żeby lista była pusta.
10. **Terminale K1, K2, K3** w VM klienta. `sudo` na kliencie pyta o hasło (widać to w `evidence/2026-12-22-t24-cable-cut/raw/client-terminal1.txt`, linia 2: `[sudo] password for beton:`), a znacznik czasu `sudo` jest osobny dla każdego terminala. Wpisz hasło z wyprzedzeniem w K1 i K3 (każde użycie `sudo` odnawia 15 minut):

    ```
    sudo -v
    ```

    [DP-14]
11. **Historia poleceń** w K1 i K3, żeby długich poleceń nie pisać z ręki. Wklej raz w K1:

    ```
    history -s 'sudo /opt/busvpn/venv/bin/busvpn client --config /etc/busvpn/client.toml  # normalny'
    history -s 'sudo /opt/busvpn/venv/bin/busvpn client --config /etc/busvpn/client.toml --keylog ~/keylog-demo/tls.keys  # keylog'
    history -s 'sudo /opt/busvpn/venv/bin/busvpn client --config /etc/busvpn/client.toml --cert /etc/busvpn/demo/expired.chain.crt --key /etc/busvpn/demo/expired.key  # expired'
    history -s 'sudo /opt/busvpn/venv/bin/busvpn client --config /etc/busvpn/client.toml --cert /etc/busvpn/demo/rogue-ca.chain.crt --key /etc/busvpn/demo/rogue-ca.key  # rogue'
    history -s 'sudo /opt/busvpn/venv/bin/busvpn client --config /etc/busvpn/client.toml --cert /etc/busvpn/demo/demo-revoke.chain.crt --key /etc/busvpn/demo/demo-revoke.key  # revoke'
    ```

    Użycie: Ctrl+R, znacznik (`normalny`, `keylog`, `expired`, `rogue`, `revoke`), Enter. Znacznik po `#` jest komentarzem i nie wpływa na polecenie. Polecenia w skrypcie (sekcja 3) są podane bez znaczników i są tą samą treścią. W K3:

    ```
    history -s 'sudo tcpdump -ni tun0 -l -A  # tun'
    history -s 'sudo tcpdump -ni any -e icmp  # any'
    ```

12. **S1:** dziennik serwera na żywo, bez starych linii:

    ```
    sudo journalctl -u busvpn-server.service -f -n 0 -o cat
    ```

    (`-o cat` pokazuje samą treść bez przedrostka syslog, czytelniej na rzutniku) [DP-1].
13. **VB: PowerShell na hoście** (D39). Dwa polecenia odcinają i przywracają kabel Adaptera 2 klienta (host-only, w gościu `enp0s8`). Obydwa wykonano 2026-12-22 i **nic nie wypisują** **[zapis: evidence/2026-12-22-t24-cable-cut/raw/host-powershell.txt]**:

    ```
    & "C:\Program Files\Oracle\VirtualBox\VBoxManage.exe" controlvm BUS-client setlinkstate2 off
    ```

    ```
    & "C:\Program Files\Oracle\VirtualBox\VBoxManage.exe" controlvm BUS-client setlinkstate2 on
    ```

    Operator wywołania `&` jest potrzebny, bo ścieżka jest w cudzysłowie: bez niego PowerShell czyta ją jako napis, nie jako program. `controlvm` działa tylko na uruchomionej VM; nazwy uruchomionych maszyn podaje `& "C:\Program Files\Oracle\VirtualBox\VBoxManage.exe" list runningvms`. **Historia poleceń (żeby na scenie nie pisać ścieżki):** teraz, przed startem VPN, wpisz i wykonaj `off`, po kilku sekundach `on`. W K2 `ip -br addr show enp0s8` pokazuje przy odciętym kablu `enp0s8 DOWN` bez adresu, a po `on` po chwili znów `192.168.56.20/24` (NetworkManager przywraca profil `hostonly` sam, w teście po 0,2 s od pojawienia się nośnika) **[zapis: evidence/2026-12-22-t24-cable-cut/raw/client-terminal3.txt]**. Potem `ping -c 3 192.168.56.10` w K2: 0% strat. Na scenie wystarczą wtedy dwa naciśnięcia strzałki w górę i Enter, za pierwszym użyciem (odcięcie) pojawia się `off`, za drugim (przywrócenie) `on`. Przed Enterem przeczytaj na ekranie, czy to `off`, czy `on`. Kolejność w historii PowerShell sprawdza próba 1 [DP-24].
14. **Nie zamykaj** niczego, co nie jest potrzebne, wyłącz powiadomienia, zamknij inne programy w hoście i VM.

### 2.3 T-15 minut: próba na sucho (około 3 minuty)

Cel: wykryć przed pokazem wszystko, co psuje start (zegar, CRL, tożsamości, sieć). Pełny przebieg to próba T24, tu tylko dwie tożsamości, które muszą wejść.

| Krok | Gdzie | Polecenie lub czynność | Oczekiwane |
| :- | :- | :- | :- |
| 1 | S2 | `sudo systemctl start busvpn-server.service` | S1: linia `listening on 192.168.56.10:8443 ...` |
| 2 | K1 | klient `normalny` (A3) | linia `connected to 192.168.56.10:8443 (certificate for 'vpn.bus.lab' verified, TLSv1.3 TLS_AES_256_GCM_SHA384) as 10.10.10.2 ...` |
| 3 | K2 | `curl --max-time 5 http://10.10.20.2/ \| grep h1` | `<h1>BUS VPN: private LAN</h1>` |
| 4 | K1 | Ctrl+C, potem klient `revoke` (D1) | `connected to ...`; w S1 `session started: 'demo-revoke' ...` |
| 5 | K1 | Ctrl+C | `The VPN has stopped: ...` (INFO) |
| 6 | S2 | `sudo systemctl stop busvpn-server.service busvpn-lan.service` | dwie jednostki `inactive` |
| 7 | WS | Capture, Restart (Ctrl+R); K1, K2, K3: `clear` | puste okna |

Jeśli któryś krok zawodzi, masz 15 minut na naprawę (sekcja 4). Nie wykonuj tu `publish-crl.sh`: unieważnia `demo-revoke`.

### 2.4 T-2 minuty: lista kontrolna stanu wyjściowego

| Sprawdź | Jest |
| :- | :- |
| Serwer zatrzymany (S2: `systemctl is-active busvpn-server.service`) | `inactive` |
| Brak `tun0` na kliencie, brak działającego klienta | tak |
| WS przechwytuje na `enp0s8`, lista pusta, pole logu kluczy puste | tak |
| K3 pusty, K1 pusty, hasło `sudo` wpisane w K1 i K3 | tak |
| S1 pokazuje dziennik (`-f -n 0`), S2 jest w katalogu repozytorium | tak |
| `~/keylog-demo/tls.keys` istnieje, rozmiar 0, tryb 600 | tak |
| VB: w historii PowerShell `off` i `on` (dwa razy strzałka w górę), na kliencie `ip -br addr show enp0s8` ma `192.168.56.20/24` | tak |
| Blokada ekranu wyłączona, czcionki duże | tak |
| Zegar widoczny dla autora, który nie pisze | tak |

## 3. Skrypt

Konwencja: nagłówek kroku to **numer, czas początku, okno, kto pisze i mówi**. Polecenie jest w osobnym bloku, do skopiowania. "Ekran" to to, co ma się pojawić. "Mówimy" to jedno lub dwa zdania (wyjaśnienia dłuższe są w sekcji 7). Gdy krok zawodzi, patrz sekcja 4 pod tym samym numerem.

### Z0 · 0:00 · wstęp · mówi Artur · 0:20

Stan ekranów: K2 widoczny, WS z pustą listą, S1 z pustym dziennikiem.

**Mówimy:** "Pokażemy klienta i serwer VPN napisane w Pythonie. Pakiety IP z urządzenia TUN idą do serwera przez połączenie TLS 1.3 z wzajemnym uwierzytelnieniem certyfikatami. To są dwie maszyny wirtualne: ta jest klientem, serwer działa obok."

### Etap A: Rdzeń (0:20 do 3:00)

#### A1 · 0:20 · K2 · pisze i mówi Paweł

```
curl --max-time 5 http://10.10.20.2/
```

**Ekran:** po 5 s `curl: (28) Connection timed out after 5002 milliseconds`. **[zapis: evidence/2026-12-21-t23-two-machines/runs/two-vms-2/client/raw/c0-curl.txt, dwie VM]**

**Mówimy:** "Strona 10.10.20.2 leży w sieci prywatnej za serwerem. Bez tunelu klient jej nie osiąga."

#### A2 · 0:30 · S2 · pisze i mówi Paweł

```
sudo systemctl start busvpn-server.service
```

**Ekran S1:** linie systemd i linia `listening on 192.168.56.10:8443 (IPv4 only); a client can reach 10.10.10.1, 10.10.20.0/24` **[zapis: evidence/2026-12-21-t23-two-machines/runs/two-vms-2/server/journal.txt, dwie VM, dziennik obu usług bez przedrostka syslog]** [DP-1: czas startu i wygląd w S1 na żywo]. Start trwa kilka sekund (usługa sieci LAN startuje pierwsza).

**Mówimy:** "Serwer to usługa systemd bez uprawnień roota: ma tylko CAP_NET_ADMIN i nasłuchuje wyłącznie na adresie sieci host-only." (sprawdzone w T21, `deploy/server.md`)

#### A3 · 0:40 · K1 · pisze i mówi Paweł

```
sudo /opt/busvpn/venv/bin/busvpn client --config /etc/busvpn/client.toml
```

**Ekran** (godzina i port mogą być inne) **[zapis: evidence/2026-12-22-t24-cable-cut/raw/client-terminal1.txt, dwie VM]**:

```
2026-12-22 12:01:03,244 INFO opened TUN device tun0 with 10.10.10.2/24, MTU 1400
2026-12-22 12:01:03,255 INFO route added: 10.10.20.0/24 dev tun0
2026-12-22 12:01:03,264 INFO watching the routes of 10.10.10.0/24, 10.10.20.0/24: one that leads around tun0 ends the client
2026-12-22 12:01:03,264 INFO connected to 192.168.56.10:8443 (certificate for 'vpn.bus.lab' verified, TLSv1.3 TLS_AES_256_GCM_SHA384) as 10.10.10.2, tunnel 10.10.10.0/24, server 10.10.10.1, MTU 1400, networks behind it: 10.10.20.0/24
```

**Mówimy:** "Klient otwiera `tun0`, dodaje tylko trasę do 10.10.20.0/24 (split tunnel, trasa domyślna się nie zmienia) i łączy się, sprawdzając certyfikat serwera dla nazwy vpn.bus.lab. `server 10.10.10.1` to adres serwera wewnątrz tunelu."

#### A4 · 1:05 · K3 i K2 · pisze Paweł

K3 (musi ruszyć po A3, bo `tun0` wcześniej nie istnieje):

```
sudo tcpdump -ni tun0 -l -A
```

K2:

```
ip route get 10.10.20.2
```

**Ekran K2** **[DP-26: dokładny wydruk `ip route get` nie ma zapisu w `evidence/`; format poniżej to oczekiwany wynik polecenia `ip`]**. Fakt, że trasa do 10.10.20.2 prowadzi przez `tun0`, jest zapisany w `evidence/2026-12-21-t23-two-machines/runs/two-vms-2/client/verdicts.txt`, V2.1 (dwie VM). Oczekiwany wydruk:

```
10.10.20.2 dev tun0 src 10.10.10.2 uid 1000
    cache
```

**Mówimy:** "Jądro kieruje ruch do sieci prywatnej przez `tun0`. Na `tun0` nasłuchuje `tcpdump`."

#### A5 · 1:20 · K2 · pisze Paweł

```
ping -c 3 10.10.10.1
```

```
curl --max-time 5 http://10.10.20.2/
```

**Ekran** **[z kodu: `deploy/server-net.sh` przepuszcza `icmp echo-request` z `tun0` do serwera; ping do `10.10.10.1` na dwóch VM nie ma zapisu w `evidence/`, DP-27]**: oczekiwane `3 packets transmitted, 3 received, 0% packet loss`, czasy rzędu 1 do 2 ms (rząd wielkości z pomiaru do `10.10.20.2` poniżej); `curl` zwraca stronę z `<h1>BUS VPN: private LAN</h1>` **[zapis: evidence/2026-12-21-t23-two-machines/runs/two-vms-2/client/raw/a-curl-tunnel.html, dwie VM]**. Ping do 10.10.20.2 przez tunel: 10 z 10, `rtt min/avg/max/mdev = 1.100/1.396/2.271/0.322 ms` **[zapis: evidence/2026-12-21-t23-two-machines/runs/two-vms-2/client/raw/a-ping-tunnel.txt, dwie VM]**.

**Mówimy:** "Ping do serwera w tunelu i strona z sieci prywatnej działają, bo ruch idzie tunelem."

#### A6 · 1:40 · K3 · mówi Paweł

Bez polecenia, wskazać okno K3.

**Ekran** [DP-6]: linie `IP 10.10.10.2 > 10.10.10.1: ICMP echo request ...` i `... > 10.10.20.2.80: Flags ...`, a w treści jawne `GET / HTTP/1.1`, `Host: 10.10.20.2` i `<h1>BUS VPN: private LAN</h1>`.

**Mówimy:** "Na `tun0` pakiety są jawne: widać ping i zapytanie HTTP z treścią. Nasz program czyta je z `tun0`, pakuje w ramki i wysyła przez TLS."

Paweł oddaje klawiaturę Arturowi (Wireshark).

#### A7 · 1:55 · WS · pisze i mówi Artur

W pasku filtra wpisz najpierw:

```
tcp.port==8443
```

**Ekran:** jedno połączenie TCP z `192.168.56.20` do `192.168.56.10:8443`, w nim rekordy TLS; poza ClientHello i ServerHello same `Application Data` [DP-3, DP-7]. Potem:

```
tls.handshake
```

**Ekran:** dwa wiersze: ClientHello z `192.168.56.20` i ServerHello z `192.168.56.10` (nic więcej). **[zapis: evidence/2026-12-21-t19-captures/runs/clean2-run1/raw/v1-handshake.txt, laboratorium (przestrzenie nazw, jedna VM)]** [DP-3]. Kliknij ClientHello: w panelu szczegółów rozwiń TLS, Handshake Protocol, Client Hello; pokaż `server_name` = `vpn.bus.lab`, `supported_versions` = TLS 1.3 (0x0304), `key_share`. Kliknij ServerHello: grupa `X25519MLKEM768` (4588), szyfr `TLS_AES_256_GCM_SHA384` (0x1302). **[zapis: evidence/2026-12-21-t19-captures/runs/clean2-run1/verdicts.txt, V1.3 i V1.4, laboratorium]** Na dwóch VM to samo zmierzył tshark (nie okno Wiresharka): na `enp0s8` czytelne są tylko ClientHello i ServerHello, TLS 1.3, grupa 4588 = X25519MLKEM768, szyfr 0x1302, `server_name` `vpn.bus.lab` jawny **[zapis: evidence/2026-12-21-t23-two-machines/runs/two-vms-2/client/verdicts.txt, V1.1 do V1.5, dwie VM]**.

**Mówimy:** "Na karcie fizycznej `enp0s8` jest tylko połączenie TCP do 192.168.56.10:8443. Czytelne są wyłącznie ClientHello i ServerHello, resztę szyfruje już TLS 1.3. Nazwa serwera jest jawna (SNI), to ograniczenie, które znamy. Wymieniono klucz hybrydowy, post-kwantowy, X25519MLKEM768."

#### A8 · 2:30 · WS · pisze i mówi Artur

```
ip.addr==10.10.10.0/24 || ip.addr==10.10.20.0/24
```

**Ekran:** pusta lista, w pasku stanu `Displayed: 0` [DP-7]. Na dwóch VM przy działającym tunelu na `enp0s8` było 0 ramek z adresem 10.10.x.x i 0 ramek znacznika ping **[zapis: evidence/2026-12-21-t23-two-machines/runs/two-vms-2/client/verdicts.txt, V2.2, dwie VM, tshark]**. (Laboratorium (przestrzenie nazw, jedna VM): na WAN ten filtr dał 0 ramek, `evidence/2026-12-21-t19-captures/runs/clean2-run1/verdicts.txt`, V2.2.)

**Mówimy:** "Na karcie fizycznej nie ma ani jednego pakietu z adresem 10.10.x.x: ping i HTTP, które widzieliśmy jawnie na `tun0`, wychodzą stąd tylko zaszyfrowane."

**Punkt kontrolny 3:00** (sekcja 1.4).

### Etap B: handshake odszyfrowany logiem kluczy (3:00 do 5:20)

#### B1 · 3:00 · K1 · pisze i mówi Artur

W K1 Ctrl+C. W K3 Ctrl+C, jeśli `tcpdump` jeszcze działa.

**Ekran K1 (ostatnie linie)** **[zapis: evidence/2026-12-22-t24-cable-cut/raw/client-terminal1.txt, dwie VM]**:

```
... INFO stopped on request
... INFO The VPN has stopped: traffic for 10.10.10.0/24, 10.10.20.0/24 is not protected now
```

**Mówimy:** "Program mówi wprost: po jego zakończeniu nic nie chroni ruchu do sieci prywatnych. To znane ograniczenie, nie mamy kill switcha (F1)."

#### B2 · 3:10 · K1 i K2 · pisze Artur

K1:

```
sudo /opt/busvpn/venv/bin/busvpn client --config /etc/busvpn/client.toml --keylog ~/keylog-demo/tls.keys
```

**Ekran:** przed linią `connected to ...` ostrzeżenie `WARNING TLS session keys are written to /home/beton/keylog-demo/tls.keys. Whoever reads that file can decrypt the traffic of these connections. Use it for lab debugging only and delete it afterwards.` **[z kodu: src/busvpn/tls.py]** (ścieżka zależy od katalogu domowego).

K2:

```
ls -l ~/keylog-demo
```

**Ekran:** `-rw------- 1 beton beton ... tls.keys`, rozmiar większy od 0 [DP-5].

**Mówimy:** "Opcja `--keylog` zapisuje klucze sesji do pliku w prywatnym katalogu i ostrzega o tym. To tylko tryb laboratoryjny (D18), bo w TLS 1.3 certyfikaty są zaszyfrowane i bez kluczy mTLS jest niewidoczny."

#### B3 · 3:30 · WS · pisze Artur

Edit, Preferences, Protocols, TLS, pole "(Pre)-Master-Secret log filename": wpisz ścieżkę pliku, OK.

```
/home/beton/keylog-demo/tls.keys
```

**Ekran:** Wireshark przelicza zapis od nowa [DP-4]. Pierwsze połączenie (z etapu A) zostaje nieczytelne, bo jego kluczy nie ma w pliku. To oczekiwane i warto to powiedzieć.

**Mówimy:** "Dajemy Wiresharkowi plik z kluczami. Ten sam zapis ruchu zostaje odszyfrowany od nowa."

#### B4 · 4:00 · WS · pisze i mówi Artur

```
tls.handshake.type==13 || tls.handshake.type==11 || tls.handshake.type==25 || tls.handshake.type==15
```

**Ekran** (w laboratorium: serwer 13, 11, 15, klient 25, 15; **[zapis: evidence/2026-12-21-t19-captures/runs/clean2-run1/raw/v3-handshake.txt, laboratorium]**) [DP-4]. Na dwóch VM tshark z logiem kluczy odczytał całą kolejność: `c>ClientHello(1) s>ServerHello(2) s>EncryptedExtensions(8) s>CertificateRequest(13) s>Certificate(11) s>CertificateVerify(15) s>Finished(20) c>CompressedCertificate(25) c>CertificateVerify(15) c>Finished(20)`, a bez logu kluczy żadnej z wiadomości 11, 13, 15, 25 **[zapis: evidence/2026-12-21-t23-two-machines/runs/two-vms-2/client/verdicts.txt, V3.0 do V3.4, dwie VM]**. Wiadomości jednego kierunku mogą być w jednej ramce. Kliknij ramkę serwera i rozwiń: CertificateRequest (z rozszerzeniem `compress_certificate`), Certificate (łańcuch z `vpn.bus.lab`, wystawca BUS VPN Intermediate CA), CertificateVerify. Kliknij ramkę klienta: CompressedCertificate (typ 25) i CertificateVerify.

**Mówimy:** "Serwer żąda certyfikatu klienta (CertificateRequest), pokazuje własny łańcuch i dowodzi posiadania klucza (CertificateVerify). Klient robi to samo: to jest mTLS. Certyfikat klienta jest skompresowany (typ 25, RFC 8879), więc Wireshark nie pokazuje jego podmiotu. Tożsamość klienta widać po stronie serwera."

#### B5 · 4:50 · S1 · mówi Artur

Bez polecenia, wskazać okno S1.

**Ekran** **[zapis: evidence/2026-12-21-t23-two-machines/runs/two-vms-2/server/journal.txt, dwie VM]**: `session started: 'bus-client' from 192.168.56.20:<port>, address 10.10.10.2, TLSv1.3 TLS_AES_256_GCM_SHA384`.

**Mówimy:** "Serwer bierze nazwę klienta z zweryfikowanego certyfikatu, nie z niczego, co klient napisze sam."

#### B6 · 5:00 · K1 i K2 · pisze Artur

K1: Ctrl+C (klient musi się skończyć przed skasowaniem pliku). K2:

```
rm -r ~/keylog-demo
```

```
ls ~/keylog-demo
```

**Ekran:** `ls: cannot access '/home/beton/keylog-demo': No such file or directory` (w `deploy/klient.md` tak samo opisano brak katalogu; dokładne słowa `ls` zależą od lokalizacji [DP-5]).

**Mówimy:** "Klucze usunięte zaraz po użyciu. Zostaje do posprzątania wpis w ustawieniach Wiresharka, po pokazie."

**Punkt kontrolny 5:20.**

### Etap C: odrzucone certyfikaty (5:20 do 6:20)

Oba klienty kończą się przy **pierwszej próbie**, bez `tun0`, z kodem 4: prawdziwy serwer powiedział "nie" po zakończonym handshake'u (D32). Zdania klienta są znane tylko z testów w laboratorium (`tests/integration/test_identity.py`), na dwóch maszynach nie były sprawdzane [DP-9].

#### C1 · 5:20 · K1 · pisze i mówi Artur

```
sudo /opt/busvpn/venv/bin/busvpn client --config /etc/busvpn/client.toml --cert /etc/busvpn/demo/expired.chain.crt --key /etc/busvpn/demo/expired.key
```

```
echo $?
```

**Ekran** [DP-9]: bez linii `connected`, jedna linia **[z kodu: src/busvpn/tls.py, test_identity.py]**

```
busvpn: error: The peer refused our certificate: it has expired or is not valid yet (check the clocks of both machines); or the server's CRL has expired.
```

i `4`. W S1 **[z kodu: tests/integration/test_crl.py, test_identity.py]**: `WARNING connection from 192.168.56.20:<port> closed: The peer's certificate was refused: it has expired.`

**Mówimy:** "Certyfikat jest poprawnie podpisany przez nasze CA, ale jego termin minął. Serwer odmawia po handshake'u i klient kończy się z kodem 4, bez ponawiania: to odpowiedź prawdziwego serwera."

#### C2 · 5:50 · K1 · pisze i mówi Artur

```
sudo /opt/busvpn/venv/bin/busvpn client --config /etc/busvpn/client.toml --cert /etc/busvpn/demo/rogue-ca.chain.crt --key /etc/busvpn/demo/rogue-ca.key
```

```
echo $?
```

**Ekran** [DP-9]: jedna linia **[z kodu: src/busvpn/tls.py, test_identity.py]**

```
busvpn: error: The peer refused our certificate: the peer does not trust the CA that issued it; or the server's CRL file is incomplete.
```

i `4`. W S1 `WARNING connection from ... closed: The peer's certificate was refused: it was not issued by our root CA, or the intermediate certificate is missing from the chain file.` **[z kodu]**. **W S1 nie może pojawić się `session started`.**

**Mówimy:** "Ten certyfikat wystawiło obce CA, które podszywa się pod nasze: nazwy wyglądają znajomo, ale klucze są inne. Zaufanie opiera się na kluczu naszego Root CA, nie na nazwach, więc serwer odmawia. `rogue-ca` to tylko nazwa pliku z tożsamością; w certyfikacie jest CN=client1."

Uwaga: `client1` to prawdziwa nazwa klienta testowego, ale sesja dla niej **nie powstaje**, bo odmowa następuje przed jej rozpoczęciem (stąd kontrola braku `session started` w S1). Nazwa `rogue-ca` nie występuje w żadnym logu ani w Wiresharku; jeśli gdziekolwiek pojawia się nazwa z certyfikatu, to `client1`. Podmiot sprawdzisz: `sudo openssl x509 -in /etc/busvpn/demo/rogue-ca.chain.crt -noout -subject` [DP-8].

**Punkt kontrolny 6:20.**

### Etap D: unieważnienie na żywo (6:20 do 8:00)

#### D1 · 6:20 · K1 i K2 · pisze Artur

K1:

```
sudo /opt/busvpn/venv/bin/busvpn client --config /etc/busvpn/client.toml --cert /etc/busvpn/demo/demo-revoke.chain.crt --key /etc/busvpn/demo/demo-revoke.key
```

K2:

```
ping -c 2 10.10.10.1
```

**Ekran:** linia `connected to ...` jak w A3; w S1 `session started: 'demo-revoke' ...` **[z kodu: deploy/klient.md, 6.4]**; ping 2 z 2.

**Mówimy:** "Ta tożsamość ma ważny certyfikat, więc wchodzi. Teraz cofniemy jej dostęp, gdy sesja jest otwarta."

#### D2 · 6:45 · S2 · pisze Artur, **drugi autor czyta nazwę na głos przed Enterem**

```
deploy/publish-crl.sh demo-revoke
```

Błędna nazwa to na przykład unieważniony `bus-client`: unieważnienia nie da się cofnąć, a nowy certyfikat wymaga `scripts/pki/issue.sh pki bus-client`, nowej paczki i instalacji (`deploy/klient.md`, rozdziały 1 i 2).

**Ekran** [DP-10]: `revoked demo-revoke (serial ...)`, `published .../pki/crls.pem: root CRL valid until ..., intermediate CRL valid until ...`, `installed /etc/busvpn/crls.pem (644 root:root)`, `restarted busvpn-server.service: every open session has ended, also one of demo-revoke; the other clients connect again by themselves` **[z kodu: deploy/publish-crl.sh, scripts/pki/revoke.sh i common.sh]**. Przy okazji linia `intermediate CRL valid until` jest kontrolą ważności CRL.

**Mówimy:** "Skrypt unieważnia certyfikat, instaluje nową listę CRL i restartuje serwer. Restart jest potrzebny, bo serwer sprawdza CRL tylko przy handshake'u: bez niego otwarta sesja trwałaby dalej (F3, D14)."

#### D3 · 7:00 · K1 · pisze Artur

K1 samo pokaże przebieg. Po końcu klienta:

```
echo $?
```

**Ekran** [DP-10] **[z kodu: src/busvpn/client.py, tests/integration/test_reconnect.py]**:

```
... WARNING the connection ended: the server is shutting down. Traffic for the tunnel is held back, not sent in the clear: tun0 and its routes stay
... INFO next attempt in 1 s
... ERROR The VPN has stopped: traffic for 10.10.10.0/24, 10.10.20.0/24 is not protected now
busvpn: error: The peer refused our certificate: it has been revoked.
```

i `4`. Między liniami mogą być `attempt N failed: cannot reach the server ...`, gdy serwer jeszcze wstaje. W laboratorium od naprawy do końca klienta mijała 1,0 s (**[zapis: evidence/2026-12-20-t17a-robustness-tests/README.md, laboratorium]**); po restarcie na dwóch maszynach czas jest nieznany [DP-10].

**Mówimy:** "Klient próbuje wrócić po restarcie. Serwer odpowiada, że certyfikat jest unieważniony, a to odpowiedź prawdziwego serwera po handshake'u, więc klient kończy się z kodem 4 i nie ponawia." Jedno zdanie o wyjściu: "Po końcu klienta ruch do sieci prywatnej nie jest chroniony: znane ograniczenie F1."

#### D4 · 7:30 · K1 i K2 · pisze Artur

K1 (znacznik `normalny`):

```
sudo /opt/busvpn/venv/bin/busvpn client --config /etc/busvpn/client.toml
```

K2:

```
ping -c 2 10.10.10.1
```

**Ekran:** `connected to ...`; ping 2 z 2; w S1 `session started: 'bus-client' ...`.

**Mówimy:** "Inny klient łączy się bez żadnej zmiany, bo unieważniony został tylko jeden certyfikat."

Ten klient zostaje uruchomiony na etap E. Przekazanie klawiatury Pawłowi.

**Punkt kontrolny 8:00.**

### Etap E: przerwa łącza (8:00 do 10:00)

Wymaga działającego `bus-client` (D4; jeśli D4 pominięto, najpierw polecenie z A3).

**Co wiadomo, a czego nie.** Etap opiera się na jednym teście z 2026-12-22 na dwóch VM (`evidence/2026-12-22-t24-cable-cut/raw/`). Kabel Adaptera 2 klienta był odcięty poleceniem z hosta przez około 80 s, czyli dłużej niż w pokazie. Test pokazał: `VBoxManage` działa i niczego nie wypisuje; NetworkManager zdejmuje adres z `enp0s8` i sam go przywraca; obie strony wykrywają przerwę po 15 s ciszy; klient ponawia próby z rosnącymi pauzami i wraca sam; kontrola tras (D33) go nie kończy. Test **nie** pokazał: braku wycieku (K3, czyli `tcpdump`, nie działał), widoku Wiresharka na `enp0s8` w czasie przerwy, godzin poleceń `off` i `on` ani powrotu po krótszej przerwie. Dlatego moment przywrócenia w E4 jest propozycją do sprawdzenia na próbie 1 [DP-20].

#### E1 · 8:00 · K3 i K2 · pisze Paweł

K3 (przechwytuje ICMP na wszystkich interfejsach, z nazwą interfejsu w każdej linii; jawny ping poza `tun0` byłby od razu widoczny, także na `enp0s3` z trasą domyślną; filtr `icmp` nie pokaże prób TCP, o których mowa w E3):

```
sudo tcpdump -ni any -e icmp
```

K2:

```
ping -O 10.10.20.2
```

**Ekran** [DP-6]: odpowiedzi `64 bytes from 10.10.20.2: icmp_seq=N ttl=63 time=...`, czasy od 1,04 do 2,36 ms w całym teście **[zapis: evidence/2026-12-22-t24-cable-cut/raw/client-terminal2.txt, dwie VM]**. Ping do `10.10.20.2` przez tunel między VM działa (DP-13 potwierdzony, patrz sekcja 9). W K3 linie z nazwą interfejsu `tun0` (żądania i odpowiedzi); K3 nie działał w teście z 2026-12-22, więc układ linii `-e` na `any` nie jest zmierzony [DP-6].

**Mówimy:** "Ping idzie do sieci prywatnej przez tunel. `tcpdump` na wszystkich kartach widzi go wyłącznie na `tun0`."

#### E2 · 8:10 · host (VB) · pisze Paweł

Odcięcie kabla karty host-only **klienta** (Adapter 2). W oknie VB (PowerShell) dwa razy strzałka w górę, sprawdź na ekranie, że to `off`, Enter. Polecenie jest też w 2.2, punkt 13:

```
& "C:\Program Files\Oracle\VirtualBox\VBoxManage.exe" controlvm BUS-client setlinkstate2 off
```

**Ekran VB:** nic, polecenie niczego nie wypisuje **[zapis: evidence/2026-12-22-t24-cable-cut/raw/host-powershell.txt, dwie VM]**. W VM klienta `enp0s8` traci nośnik: `ip -br addr show enp0s8` daje `enp0s8 DOWN` **bez adresu**, a `nmcli` stan `unavailable` **[zapis: evidence/2026-12-22-t24-cable-cut/raw/client-terminal3.txt]**; dziennik NetworkManagera ma wpis `device (enp0s8): state change: activated -> unavailable (reason 'carrier-changed', ...)`. Godzina tego wpisu (12:02:18,8) jest o 8,4 s późniejsza niż początek ciszy wynikający z logu klienta (12:02:10,4), więc nie wolno jej podawać jako godziny odcięcia (README, sekcja 9, "The gap between the last frame and the carrier event") [DP-25]. Sposób A działa, więc pozostałe zostają tylko jako zapas: sposób B (menu: w oknie VM klienta prawy przycisk na ikonie sieci na pasku stanu; podręcznik VirtualBox 7.2 opisuje to jako "Right-click to connect or disconnect a network adapter", nazwa pozycji i numeracja niesprawdzone) i sposób C (`tc netem` na `enp0s8`, sekcja 4, niesprawdzony na dwóch VM [DP-17]).

**Mówimy:** "Odcinamy kabel sieci host-only od klienta."

Od tej chwili liczy się czas. Drugi autor mierzy.

#### E3 · 8:15 · K2, K3, WS, K1, S1 · mówi Paweł

Bez poleceń, wskazywać okna po kolei.

- K2: po ostatniej odpowiedzi `no answer yet for icmp_seq=N` (opcja `-O`) **[zapis: evidence/2026-12-22-t24-cable-cut/raw/client-terminal2.txt: odpowiedzi do `icmp_seq=16`, potem `no answer yet for icmp_seq=17` i kolejne]**.
- K3: żądania nadal wychodzą, **tylko z interfejsem `tun0`**, żadnych na `enp0s3` ani `enp0s8` [DP-6, DP-23]. Test z 2026-12-22 nie uruchamiał K3, więc tego nie zmierzono na dwóch VM. W laboratorium (przestrzenie nazw, jedna VM) podczas przerwy było 0 jawnych pakietów na WAN (T14b, `evidence/2026-12-20-t17a-robustness-tests/README.md`).
- WS na `enp0s8`: nic nowego (przy odciętej karcie to samo w każdym przypadku, więc brak wycieku pokazuje K3, nie WS) [DP-11: widoku WS w czasie przerwy nie sprawdzono].
- Po 15 s ciszy w K1 i S1 (około 8:25). Test z 2026-12-22: klient wypisał `connection lost` o 12:02:25,436, serwer o 12:02:25,439, każdy 15 s po ostatniej odebranej ramce **[zapis: evidence/2026-12-22-t24-cable-cut/raw/client-terminal1.txt i server-journal.txt, dwie VM]**. Przy pingu co sekundę czas wynosi 15 s, bez ruchu zwykle 10 do 15 s, bo liczy się od ostatniej odebranej ramki (laboratorium: 15,0 s, `evidence/2026-12-20-t17a-robustness-tests/README.md`). Linie w K1 (kolejność i słowa z testu):

  ```
  K1: ... INFO session ended: to server: 37 packets, 3108 bytes, dropped: none; from server: 23 packets, 1932 bytes, dropped: none; lasted 1 min 22 s
  K1: ... WARNING the connection ended: connection lost: nothing has arrived from the server for 15 s, the network or the server is probably down. Traffic for the tunnel is held back, not sent in the clear: tun0 and its routes stay
  K1: ... INFO next attempt in 1 s
  K1: ... WARNING attempt 1 failed: cannot reach the server 192.168.56.10:8443: timed out
  K1: ... INFO next attempt in 2 s
  S1: session of 'bus-client' ended: connection lost: nothing has arrived from the client for 15 s, the network or the client is probably down. to client: 23 packets, 1932 bytes, dropped: none; from client: 23 packets, 1932 bytes, dropped: none; lasted 1 min 22 s
  ```

  Liczniki w `session ended` i `lasted` są z testu (w pokazie będą inne); `lasted` zawiera 15 s ciszy. Linia `attempt 1 failed` pojawia się dopiero około 10 s po `next attempt in 1 s`, bo próba trwa pełny limit 10 s (`CONNECT_TIMEOUT`), a powód to `timed out`, nie "unreachable". Przypuszczalnie próby idą w tym czasie trasą domyślną przez `enp0s3`, bo `enp0s8` nie ma adresu: tego nie sprawdzono [DP-22]. Linia S1 jest dosłownie z `evidence/2026-12-22-t24-cable-cut/raw/server-journal.txt` (tam z przedrostkiem `-o short-iso`, w S1 z `-o cat` bez niego).

**Mówimy:** "Klient jeszcze nic nie wie, pingi idą do `tun0` i tam czekają, nic nie wychodzi jawnie. Po 15 sekundach ciszy (KEEPALIVE co 5 s) obie strony uznają połączenie za martwe. Klient zostawia `tun0` i trasy, więc ruch nie może pójść obok tunelu, i próbuje wrócić z rosnącymi pauzami: 1, 2, 4, 8, 16 sekund. Każda próba trwa do 10 sekund, bo serwera nie widać."

#### E4 · 8:35 · host (VB) · pisze Paweł

**Propozycja [DP-20], do potwierdzenia na próbie 1.** Gdy K1 pokaże `connection lost` (15 s po odcięciu), policz w myślach do około 10 i przywróć kabel: to około 25 s po odcięciu. Najpóźniejszy moment to chwila, w której K1 pokaże `attempt 1 failed: ... timed out` i `next attempt in 2 s` (około 26 s po odcięciu: 15 s do `connection lost` i 11 s próby 1). Liczenie do 10 jest do skalibrowania na próbie (czas reakcji, polecenia, VirtualBoxa i NetworkManagera dodaje się do niego, DP-25). W VB dwa razy strzałka w górę, sprawdź, że to `on`, Enter:

```
& "C:\Program Files\Oracle\VirtualBox\VBoxManage.exe" controlvm BUS-client setlinkstate2 on
```

(Sposób B: ponowne zaznaczenie w menu. Przy planie C: `sudo tc qdisc del dev enp0s8 root`.)

Dlaczego tu. Klient wraca przy pierwszej próbie, która zaczyna się po tym, jak `enp0s8` odzyska adres. NetworkManager przywrócił profil `hostonly` sam, 0,2 s po pojawieniu się nośnika (12:03:33,641 do 12:03:33,855) **[zapis: evidence/2026-12-22-t24-cable-cut/raw/client-terminal3.txt]**. Czasu od polecenia `on` do nośnika nie zmierzono [DP-25]. Godziny prób (pauza plus 10 s limitu, liczone od `connection lost`; z godzin w `evidence/2026-12-22-t24-cable-cut/raw/client-terminal1.txt`, te same liczby w README, sekcja 4, i w `timeline.txt`, sekcja 3; obliczone, nie zmierzone osobno):

| Próba | Zaczyna się, s po `connection lost` | Po odcięciu, około | Kończy się `timed out`, s po `connection lost` |
| :- | :- | :- | :- |
| 1 | 1,0 | 16 s | 11,0 |
| 2 | 13,0 | 28 s | 23,0 |
| 3 | 27,0 | 42 s | 37,0 |
| 4 | 45,0 | 60 s | 55,1 |
| 5 | 71,1 (w teście udana) | 86 s | |

Przy tej propozycji adres karty wraca między około 23,5 a 28,0 s po odcięciu, czyli w oknie około 4 s. W nim model daje ten sam wynik przy obu odczytach niewiadomej DP-21: próba 1 wysłała ostatni SYN około 7 s po swoim starcie, czyli około 23 s po odcięciu, i kończy się `timed out` o 26 s, a od 26 do 28 s trwa pauza przed próbą 2. Próba 2 zaczyna się o 28 s i powinna się udać: oczekiwane `connected again after 13 s without a tunnel`, około 28 s po odcięciu **[model: evidence/2026-12-22-t24-cable-cut/README.md, sekcje 8b i 9; obliczony z kodu i jednego przebiegu, nie zmierzony]**. `attempt 1 failed` jest najpóźniejszym momentem: wtedy do próby 2 zostają 2 s na reakcję, polecenie, VirtualBox i NetworkManager. Gdy próba 2 zacznie się przed powrotem adresu, kończy się `timed out`, a następna okazja jest po około 14 s (próba 3, `connected again after 27 s`).

**Wariant do wypróbowania na próbie 1, nie plan [DP-20, DP-21].** Przywrócić kabel w trakcie próby 1, 16 do 22 s po odcięciu (README, sekcja 8b i kontrola C3). Wynik zależy od niewiadomej DP-21: powrót o 28 s (próba 2, `connected again after 13 s`) albo wcześniej, najpóźniej o 23 s po odcięciu (`connected again after 8 s` lub mniej), jeśli ponowiony SYN przechodzi.

**Niewiadoma [DP-21].** Jeśli kabel wraca w trakcie trwającej próby, SYN wysłany z adresem źródłowym `enp0s3` (bo `enp0s8` nie miał adresu) może zostać powtórzony przez `enp0s8`. Nie wiadomo, czy taka próba się uda i skąd serwer ją zobaczy (README, sekcja 8b). W S1 sprawdź, że ponowna sesja przychodzi `from 192.168.56.20`.

#### E5 · 8:38 · K1, K2, S1 · mówi Paweł

**Ekran.** Zapis z testu z 2026-12-22, w którym kabel wrócił po około 80 s **[zapis: evidence/2026-12-22-t24-cable-cut/raw/client-terminal1.txt, dwie VM]**. W pokazie `N` ma wyjść około 13 s, a liczba odrzuconych pakietów będzie mniejsza [DP-20]:

```
K1: ... INFO 69 packets were thrown away that waited for the tunnel
K1: ... INFO connected again after 71 s without a tunnel, TLSv1.3 TLS_AES_256_GCM_SHA384
S1: session started: 'bus-client' from 192.168.56.20:32936, address 10.10.10.2, TLSv1.3 TLS_AES_256_GCM_SHA384
K2: odpowiedzi na ping wracają
```

Linia S1 jest z `evidence/2026-12-22-t24-cable-cut/raw/server-journal.txt` (12:03:36,581, cztery milisekundy przed `connected again` w K1); port jest przypadkowy. W teście sesja wróciła z `192.168.56.20`, ale próba zaczęła się już po powrocie adresu. Przypadek przywrócenia w trakcie próby sprawdza DP-21. Co widać:

- `N` liczy się od `connection lost`, nie od odcięcia (`interrupted` w `src/busvpn/client.py` ustawia się po wykryciu przerwy), więc **nie zawiera** pierwszych 15 s ciszy. Od odcięcia do powrotu mija około `N + 15` s. W teście 71 s po `connection lost` to około 86 s po ostatniej ramce.
- `thrown away` to pakiety, które system skierował do `tun0` w czasie przerwy i które czekały w jego kolejce. Po powrocie klient je odrzuca (`discard_queued`, `src/busvpn/link.py`), bo TCP wewnątrz tunelu wyśle je ponownie, jeśli nadal są potrzebne. To nie jest utrata danych w tunelu.
- W teście `connected again` wypadło 2,7 s po powrocie adresu (12:03:33,855 do 12:03:36,585), bo klient czekał na koniec 16-sekundowej pauzy; próba 5 udała się od razu **[zapis: client-terminal1.txt i client-terminal3.txt]**.
- Liczniki po obu stronach nie są równe: klient `to server: 37 packets`, serwer `from client: 23 packets` (ta sama sesja), a w drugą stronę po 23. Różnica 14 pakietów to najpewniej pingi, które klient wysłał do gniazda po odcięciu, zanim uznał połączenie za martwe; nie doszły do serwera (README, sekcja 4, "Counters": 14 + 69 = 83 pingi bez odpowiedzi; wniosek, nie pomiar). `dropped: none` nie znaczy "nic nie zginęło w sieci". Znaczy: program sam nie odrzucił żadnego pakietu z nazwanego powodu. Powody to `Drop` w `src/busvpn/packets.py`, na przykład `bad source` (adres źródłowy inny niż przydzielony), `bad destination`, `IP options`, `too large`, `malformed`, `not IPv4` i `refused by the kernel`. Pakiety, które nie dotarły przez przerwę łącza, nie są tam liczone **[zapis: client-terminal1.txt i server-journal.txt]**.
- Ping w teście: 16 odpowiedzi, `icmp_seq` od 17 do 99 bez odpowiedzi, odpowiedzi znów od 100 **[zapis: evidence/2026-12-22-t24-cable-cut/raw/client-terminal2.txt]**.
- Kontrola tras (D33) nie zakończyła klienta, gdy NetworkManager zdejmował i przywracał adres: w K1 nie ma `RouteError` ani `a policy rule was added`, a `tun0` został ten sam (zamknięty dopiero przez Ctrl+C) **[zapis: client-terminal1.txt]**.

Pokazujemy powrót pingiem, a nie długim transferem: TCP wewnątrz tunelu ma własne zegary. Zdarza się, że połączenie TCP wewnątrz tunelu rusza dopiero długo po naprawie łącza, bo ma własne, rosnące odstępy między powtórzeniami (opis: `docs/DIFFICULTIES.md`, "The tunnel is back, but the download still hangs"). Tego opóźnienia nie ma w żadnym pliku `evidence/`, więc nie podajemy liczby. Po długiej przerwie sam powrót klienta może zająć do około 40 s (pauza `RETRY_LONGEST = 30.0` s plus próba z limitem `CONNECT_TIMEOUT = 10.0` s w `src/busvpn/client.py`; obliczone z kodu, nie zmierzone). Laboratorium (przestrzenie nazw, jedna VM): naprawa następowała tuż po `attempt 1 failed`, a klient wracał po 1,9 s, czyli po pauzie 2 s (`evidence/2026-12-20-t17a-robustness-tests/README.md`).

**Mówimy:** "Klient wraca sam, bez udziału człowieka, na tym samym `tun0`. `N s` liczy się od chwili, gdy klient uznał połączenie za martwe, więc pierwszych 15 sekund ciszy nie zawiera. Pakiety, które w tym czasie czekały w kolejce, klient odrzuca, a TCP w tunelu wyśle je ponownie, jeśli są jeszcze potrzebne."

#### E6 · 9:10 · K2 · mówią oboje · 0:50

K2: Ctrl+C na pingu.

**Ekran:** statystyka `... packets transmitted, ... received, ...% packet loss` z całego okresu (pokazuje długość przerwy). W teście z 2026-12-22, przy przerwie około 80 s: `146 packets transmitted, 60 received, 58.9041% packet loss` **[zapis: evidence/2026-12-22-t24-cable-cut/raw/client-terminal2.txt]**; w pokazie strat będzie mniej.

**Mówimy (zakończenie, Artur i Paweł):** "Pokazaliśmy tunel TLS 1.3 z wzajemnym uwierzytelnieniem: ruch na karcie fizycznej jest zaszyfrowany, odrzucamy certyfikaty wygasłe i obcego CA, unieważnienie działa na żywo, a klient przeżywa przerwę łącza i wraca sam. Ograniczenia, które znamy: po zakończeniu klienta ruch do sieci prywatnej nie jest chroniony, nazwa serwera jest jawna w ClientHello, jeden klient naraz, a TCP w TCP pod stratami zamienia je w opóźnienia. Pomiary wydajności zrobiliśmy na dwóch maszynach wirtualnych na jednym laptopie, w sieci host-only, więc to nie jest sieć fizyczna: tunel dawał od 482 do 569 Mbit/s, a połączenie bez tunelu między tymi samymi maszynami od 4417 do 4630 Mbit/s." Pytania.

**[zapis: liczby w zakończeniu to mediany przebiegu 2 z `evidence/2026-12-21-t23-two-machines/figures.txt`, dwie VM: tunel 569,1 i 482,0 Mbit/s, bez tunelu 4629,8 i 4416,9 Mbit/s; pełna tabela w pytaniu 8, sekcja 7]**

## 4. Gdy coś nie działa

**Reguła 30 sekund.** Jeśli krok zawodzi i naprawa nie jest widoczna w 30 s, drugi autor mówi "pomijamy" i przechodzi do następnego etapu (punkty kontrolne w 1.4). Niczego nie naprawia się na oczach prowadzącego, jeśli kosztuje to więcej niż pół minuty. Zależności: etap E wymaga działającego `bus-client` (D4), reszta etapów jest niezależna. Etap A jest podstawą: gdy A3 nie działa, nie ma co pokazywać dalej i cały czas idzie na naprawę.

Zasada bezpieczeństwa: nie osłabiaj niczego, żeby pokaz przeszedł. Bez `CERT_NONE`, bez wyłączania sprawdzania nazwy, bez rzutowania zegara na siłę.

### A: rdzeń

| Krok | Objaw | Przyczyna | Wyjście |
| :- | :- | :- | :- |
| A1 | `curl` zwraca stronę przed startem | Został klient albo `tun0` z poprzedniej próby, albo inna trasa do 10.10.20.0/24 | `ip route get 10.10.20.2`, `ip -br link show tun0`, `pgrep -af 'busvpn client'`. Zatrzymaj klienta. Dopóki strona pokazuje się bez klienta, test niczego nie dowodzi (`deploy/klient.md`, rozdział 4) |
| A2 | `systemctl start` kończy się błędem | `server-net.sh up` odmówił: 69 (brak `lan0`), 78 (inna zapora z conntrack) | `sudo systemctl status busvpn-server.service --no-pager`, `sudo journalctl -u busvpn-server.service -n 20 --no-pager`. Pokaz w ogóle nie rusza, dopóki serwer nie wstaje (`deploy/server.md`) |
| A3 | `cannot reach the server 192.168.56.10:8443: ...`, kod 3 | Serwer nie wstał albo `enp0s8` klienta bez adresu | S2: `systemctl is-active busvpn-server.service`; K2: `ping -c 3 192.168.56.10`, `ip -br addr show enp0s8` |
| A3 | `the server replaced this connection by a newer one`, kod 4 | Klient uruchomiony dwa razy (ten sam certyfikat) | `pgrep -af 'busvpn client'`, zostaw jednego. To kod 4, więc sam klient się nie ponowi |
| A3 | `a policy rule was added: ...` lub `cannot route 10.10.20.0/24 into the tunnel: ...` albo `The VPN has stopped: ...` po zdaniu o poleceniu `ip` | Coś na kliencie zmieniło trasy lub reguły (NetworkManager, ręczna trasa). Klient kończy się celowo (D33) | Przeczytaj, którą trasę lub regułę wymienia, i uruchom jeszcze raz. Jeśli to się powtarza bez udziału człowieka, zapisz godzinę i `sudo journalctl -u NetworkManager --since '-5 min'` |
| A3 | Ostrzeżenia o certyfikacie, np. "not yet valid" | Zegary obu maszyn różnią się o ponad dobę | `date -u` na obu, napraw według `deploy/virtualbox.md`, 5.5 |
| A4 | `tcpdump: tun0: No such device exists` | `tun0` jeszcze nie istnieje, klient nie połączył się | poczekaj na `connected to` |
| A5 | `ping 10.10.10.1` bez odpowiedzi | Sesja jeszcze nie ruszyła, albo zapora serwera | S1 pokazuje sesję? `sudo deploy/server-net.sh status` na serwerze |
| A7 | Wireshark: brak uprawnień do przechwytywania | Sesja graficzna bez grupy `wireshark` (grupa działa od nowego logowania; bez zapisu w `evidence/`, do sprawdzenia na próbie 1 [DP-2]) | K2: `id -nG`. Bez `wireshark`: wylogowanie i logowanie w VM klienta (sekcja 2.1, punkt 4). W ostateczności `sudo tcpdump -ni enp0s8 -c 20 tcp port 8443`, albo `sudo wireshark -i enp0s8 -k -d tcp.port==8443,tls` (zawodny w GNOME/Wayland, D39; kompromis bezpieczeństwa opisany w 2.1) |
| A7 | W WS widać TCP, ale nie TLS | Port 8443 nie jest dekodowany jako TLS | Analyze, Decode As: TCP 8443 na TLS |
| A7 | W WS puste okno | Przechwytywanie na złej karcie (`enp0s3` zamiast `enp0s8`) | `ip -br addr`: karta z `192.168.56.20`; restart z poprawnym `-i` |
| A8 | Filtr 10.10.x.x pokazuje pakiety na `enp0s8` | To byłby prawdziwy wyciek, nie błąd pokazu | Nie ukrywaj. `ip route get 10.10.20.2`, `ip rule`. Powiedz prowadzącemu, co widzisz |

### B: handshake z logiem kluczy

| Krok | Objaw | Przyczyna | Wyjście |
| :- | :- | :- | :- |
| B2 | `TLS key log ... already exists and is accessible to group or others (mode 0664)` | Plik utworzony z innym umask | `chmod 600 ~/keylog-demo/tls.keys` |
| B2 | `cannot use ... as TLS key log: ...` | Brak katalogu lub dowiązanie symboliczne | Odtwórz katalog według 2.2, punkt 8 |
| B3 | Okno ustawień Wiresharka nie otwiera się albo pole nie przyjmuje ścieżki | Nieznane menu w danej wersji | Prawy przycisk na ramce TLS: Protocol Preferences, Transport Layer Security, "(Pre)-Master-Secret log filename" |
| B4 | Nic nie jest odszyfrowane | Plik pusty (klient bez `--keylog`), plik należy do roota (utworzony przez klienta, nie przez użytkownika), literówka w ścieżce, albo to pierwsze połączenie z etapu A | `ls -l ~/keylog-demo`. Plik root-owy: usuń, utwórz jak w 2.2, punkt 8, zrestartuj klienta (B2) i przechwytywanie (Ctrl+R) [DP-5]. Zawsze przeglądaj ramki z **drugiego** połączenia |
| B4 | W Wiresharku brak podmiotu certyfikatu klienta | To oczekiwane: typ 25, CompressedCertificate (RFC 8879) | Powiedz to; tożsamość pokazuje B5 |
| B4 | Cały etap się sypie | GUI | Plan B: opisz z `evidence/2026-12-21-t19-captures/runs/clean2-run1/raw/v3-handshake.txt` (laboratorium) i pomiń do C |

### C: odrzucone certyfikaty

| Krok | Objaw | Przyczyna | Wyjście |
| :- | :- | :- | :- |
| C1, C2 | `sudo` pyta o hasło | Brak `sudo -v` w tym terminalu | Wpisz hasło; następnym razem wpisz je z wyprzedzeniem (2.2, punkt 10) |
| C1, C2 | Klient **łączy się** | Zły plik (ważny certyfikat) albo `demo-revoke` pod nazwą | Zatrzymaj. `sudo openssl x509 -in /etc/busvpn/demo/expired.chain.crt -noout -enddate`. Jeśli tak jest naprawdę, odmowa nic by nie pokazała, a to błąd instalacji: pomiń etap |
| C1, C2 | Kod 3 zamiast 4 i `cannot reach the server` | Serwer nie działa | S2: `systemctl is-active busvpn-server.service`, start jak w A2 |
| C1, C2 | Zdanie klienta różni się od oczekiwanego | Zdania pochodzą z laboratorium [DP-9]. Alerty "expired" i "unknown CA" są dla klienta niejednoznaczne: wygasła lub niepełna CRL na serwerze daje to samo | **Dokładny powód jest w S1.** Jeśli S1 pisze o CRL: wygasła CRL odrzuca też wszystkich klientów, odnów według 2.1, punkt 2, i etap pomiń |
| C2 | W S1 jest `session started: 'client1'` | `rogue-ca` przeszedł | Zatrzymaj pokaz i zgłoś: to byłaby luka, nie błąd skryptu |
| C2 | Prowadzący pyta o `client1` albo szuka nazwy `rogue-ca` w logu lub w Wiresharku | `rogue-ca` to tylko nazwa pliku tożsamości, w certyfikacie jest CN=client1 | Wyjaśnij jak w C2: zaufanie wynika z klucza CA, a odmowa następuje, zanim sesja dla `client1` powstanie. Podmiot: `sudo openssl x509 -in /etc/busvpn/demo/rogue-ca.chain.crt -noout -subject` |

### D: unieważnienie

| Krok | Objaw | Przyczyna | Wyjście |
| :- | :- | :- | :- |
| D1 | `demo-revoke` odmówiony przy pierwszym uruchomieniu | Unieważniony po poprzedniej próbie | Przed pokazem: przywróć według `deploy/klient.md`, 6.6 do 6.7 (około 2 min). W trakcie pokazu nie ma na to czasu: pomiń etap D, od razu E z `bus-client` (punkt kontrolny w 1.4) |
| D2 | `publish-crl.sh: /etc/busvpn does not exist: deploy first ...` albo błąd `sudo -n` | Brak wdrożenia lub `sudo` na serwerze | Zgłoś; bez tego D nie działa, pomiń |
| D2 | `no certificate was ever issued for demo-revoke` | Nie ma takiej tożsamości w PKI | `deploy/demo-bundle.sh`, potem instalacja na kliencie |
| D3 | Klient nie kończy się w ciągu 15 s | Serwer nie wstał po restarcie (S1) albo klient ponawia próby (`attempt N failed ...`) | S2: `systemctl is-active busvpn-server.service`; jeśli `failed`: `sudo systemctl start busvpn-server.service` |
| D3 | Klient kończy się innym zdaniem lub kodem 3 | Powód inny niż unieważnienie | Zapisz zdanie z K1 i linię z S1; nie używaj `openssl s_client </dev/null` do pokazania odmowy: wypisze `CONNECTION ESTABLISHED` i zakończy się kodem 0, bo w TLS 1.3 klient kończy handshake przed sprawdzeniem jego certyfikatu przez serwer. Powód zawsze jest w S1 |
| D4 | `bus-client` odmówiony ("revoked") | Unieważniono zły certyfikat | Koniec pokazu tej części: `bus-client` trzeba wystawić od nowa (`scripts/pki/issue.sh pki bus-client`, nowa paczka i instalacja jak w `deploy/klient.md`, rozdział 1 i 2) |
| D4 | `busy` (kod 4) | Poprzednia sesja jeszcze trwa | S1: kto jest połączony; `sudo systemctl restart busvpn-server.service` |

### E: przerwa łącza

| Krok | Objaw | Przyczyna | Wyjście |
| :- | :- | :- | :- |
| E2, E4 | Polecenie w oknie VB niczego nie wypisuje | To normalny wynik: oba polecenia (`off`, `on`) w teście z 2026-12-22 nic nie wypisały (`evidence/2026-12-22-t24-cable-cut/raw/host-powershell.txt`) | Kontrola w K2: `ip -br addr show enp0s8` pokazuje po `off` `DOWN` bez adresu, po `on` znów `192.168.56.20/24`. Błąd składni PowerShell przy poleceniu zaczynającym się od cudzysłowu: brak `&` przed ścieżką (komunikatu nie sprawdzono) |
| E2 | Pingi wciąż są odpowiadane po odcięciu | Odcięto zły adapter (np. Adapter 1) albo zła VM | K2: `ip -br addr show enp0s8`: przy odciętej karcie `DOWN` bez adresu (zmierzone 2026-12-22, `client-terminal3.txt`); `ip -br link show enp0s8` powinno dodać `NO-CARRIER` (niezmierzone). Sprawdź numer adaptera w ustawieniach VM (`deploy/virtualbox.md`, 3.1: host-only to Adapter 2) i nazwę w poleceniu (`list runningvms`) |
| E4, E5 | Po przywróceniu kabla `attempt N failed ... timed out`, powrót później niż 13 s | Próba zaczęła się, zanim `enp0s8` odzyskała adres; propozycja przywrócenia ma okno około 4 s (README, sekcja 9) [DP-20] | Nic nie rób i nie komentuj ponad jedno zdanie: następna próba zaczyna się po około 14 s i powinna się udać (`connected again after 27 s`). Sprawdź w S1, że sesja przychodzi `from 192.168.56.20` [DP-21]. Jeśli powrót wypada po 9:10, skróć E6 do 0:20 (1.4) |
| E4, E5 | Brak powrotu po ponad 40 s | Adres `enp0s8` nie wrócił (NetworkManager przywrócił go sam w teście z 2026-12-22, w 0,2 s po nośniku, więc to nieoczekiwane) albo pauza między próbami urosła do 30 s | K2: `ip -br addr show enp0s8`. Bez adresu: `sudo nmcli connection up hostonly` (profil `hostonly` potwierdzony w dzienniku NetworkManagera z 2026-12-22, `client-terminal3.txt`). Klient próbuje sam co najwyżej co 30 s |
| E3, E5 | Klient kończy się sam: `a policy rule was added`, `RouteError` albo `The VPN has stopped` | Zmiana tras lub reguł podczas cyklu kabla (D33). W teście z 2026-12-22 tak się **nie** stało: NetworkManager zdjął i przywrócił adres, a klient działał dalej (`client-terminal1.txt`) | Uruchom klienta jeszcze raz (A3). Zapisz w protokole próby: to wynik, nie wada skryptu [DP-11] |
| E3, E5 | Kod 4, `replaced` | Drugi klient `bus-client` | `pgrep -af 'busvpn client'` |
| E2 | Menu VirtualBox inne niż opisano | Wersja VirtualBox | Użyj `VBoxManage` (sposób A) |
| E2 | Plan C (tylko gdyby `VBoxManage` zawiódł; plan A, kabel, zadziałał 2026-12-22) | Przy planie A karta traci nośnik i NetworkManager zdejmuje adres, ale przywraca go sam | Na kliencie: `sudo tc qdisc add dev enp0s8 root netem loss 100%`, odwołanie `sudo tc qdisc del dev enp0s8 root`. Tylko `enp0s8`, **nigdy** `enp0s3`. To odcięcie jednostronne (wychodzące z klienta): czy obie strony kończą wtedy sesję, nie zmierzono ani w laboratorium (zapis w `evidence/` dotyczy cięcia obu kierunków), ani na dwóch VM; wymaga modułu `sch_netem` [DP-17]. Przy tym planie WS i K3 nie widzą porzuconych pakietów |

### Wspólne

| Objaw | Wyjście |
| :- | :- |
| Zniknął kursor lub VM przechwyciła klawiaturę | Prawy Ctrl hosta (domyślny klawisz hosta VirtualBox) zwalnia |
| Ekran VM zablokowany | odblokuj hasłem; w przygotowaniu wyłącz blokadę (2.2, punkt 1) [DP-14] |
| Wireshark nie reaguje | Nie czekaj dłużej niż 30 s; pokaż to samo w terminalu: `sudo tcpdump -ni enp0s8 -c 20 tcp port 8443` |
| `sudo` na kliencie prosi o hasło w środku pokazu | Wpisz je; nie komentuj |

## 5. Skróty i dodatki

### Co pominąć przy krótszym czasie

Kolejność ważności: A (obowiązkowy), C, D, B, E. Wszystko poniżej to ścieżka, nie nowy skrypt.

| Czas | Ścieżka | Co odpada |
| :- | :- | :- |
| 5:00 | Z0 (0:10), A bez A4 i A6 (czyli bez `tcpdump`, 2:20), C (0:45), D bez ping w D1 i D4 (1:30), zakończenie (0:15) | B (log kluczy), E (przerwa łącza); dopowiedz jednym zdaniem i wskaż `evidence/2026-12-21-t19-captures/` oraz `evidence/2026-12-20-t17a-robustness-tests/` (laboratorium) |
| 7:00 | jak 5:00 plus B bez B5 (około 2:00) | E |
| 10:00 | plan z 1.4 | nic |

Wskazówka: etap B jest drogi (Wireshark, GUI), etap E jest ryzykowny (VirtualBox, sieć gościa). Przy krótszym czasie tnij E pierwszy, B drugi.

### Co dodać przy 15 minutach

Każdy dodatek jest samodzielny i ma miejsce w skrypcie. Czasy to założenie [DP-16].

#### +1 · jedno połączenie TCP · po A5 · 0:30 · K2

```
ss -tn dst 192.168.56.10:8443
```

**Ekran:** jedno połączenie `ESTAB` z `192.168.56.20` do `192.168.56.10:8443`: cały ruch tunelu to ta jedna sesja TCP (`ss` pokazuje też porty, numer lokalnego portu jest przypadkowy).

#### +2 · ograniczenie F1 na żywo · po B6, gdy klient jest zatrzymany · 1:00 · K3 i K2

K3:

```
sudo tcpdump -ni any -e icmp
```

K2:

```
ping -c 3 10.10.20.2
```

**Ekran** [DP-18]: żądania `ICMP echo request` wychodzą jawnie przez `enp0s3` (trasa domyślna), nie przez `tun0`, bo klienta nie ma. Dwie VM (tshark z T23): po końcu klienta trasa do 10.10.20.2 prowadzi przez `enp0s3`, 10 ramek znacznika jest widocznych na `enp0s3` i 0 z 10 pingów dostaje odpowiedź (`evidence/2026-12-21-t23-two-machines/runs/two-vms-2/client/verdicts.txt`, V2.3); polecenia K3 z tego dodatku na dwóch VM jeszcze nie uruchomiono. Laboratorium (przestrzenie nazw, jedna VM): po końcu klienta 10 ramek jawnych na WAN i 0 odpowiedzi (`evidence/2026-12-21-t19-captures/runs/clean2-run1/verdicts.txt`, V2.3). To samo ograniczenie, które klient wypisał w B1. **Mówimy:** "Kill switch to rozszerzenie, które świadomie odrzuciliśmy (F1)."

#### +3 · format ramki w odszyfrowanym TLS · po B4 · 1:00 · WS

W ramce z danymi aplikacji z drugiego połączenia otwórz zakładkę z odszyfrowanymi danymi (pod panelem szczegółów). **Ekran** [DP-19]: bajt typu `01` (DATA), dwa bajty długości, potem pakiet IPv4 zaczynający się od `45`. Definicja: `src/busvpn/framing.py` (typ 1 bajt, długość 2 bajty, potem ładunek). W laboratorium 10 pingów to 10 x 109 bajtów danych TLS na WAN (84 bajty echo + 3 bajty nagłówka ramki + 22 bajty TLS; `evidence/2026-12-21-t19-captures/README.md`, V2.2). **Mówi Paweł.**

#### +4 · serwer bez uprawnień roota · po A2 · 1:00 · S2

```
sudo grep -E 'CapEff|CapBnd|NoNewPrivs' /proc/$(systemctl show -p MainPID --value busvpn-server.service)/status
```

**Ekran:** `CapEff` i `CapBnd` równe `0000000000001000` (tylko CAP_NET_ADMIN) i `NoNewPrivs: 1`. Tak wyglądał wynik w T21 na serwerze (`deploy/server.md`, "What was tested"); to nie jest zapis w `evidence/`.

#### +5 · usługa nie czyta klucza CA · po +4 · 0:30 · S2

Polecenie sprawdza dostęp i nie wypisuje żadnej zawartości klucza:

```
sudo -u busvpn test -r /home/beton/VPN-TLS-server/bus-vpn/pki/root/ca.key && echo "CAN READ" || echo "cannot read"
```

**Ekran:** `cannot read` (T21: konto `busvpn` nie czyta kluczy CA, `deploy/server.md`).

#### +6 · Wireshark na `tun0` obok `enp0s8` · po A5 · 1:30 · K2 i WS

```
wireshark -i tun0 -k >/dev/null 2>&1 &
```

Ponów `ping -c 3 10.10.10.1` i `curl --max-time 5 http://10.10.20.2/`: w nowym oknie ICMP i HTTP jawnie, w oknie `enp0s8` tylko rekordy TLS. Okno `tun0` znika razem z `tun0` przy końcu klienta.

Nie dodawaj żywego pomiaru przepustowości. W sieci prywatnej demo działa tylko strona WWW (`deploy/busvpn-lan.sh`), a `iperf3` do `10.10.10.1` blokuje zapora serwera (łańcuch `input` w `deploy/server-net.sh` przepuszcza z `tun0` tylko ping; `evidence/2026-12-21-t20-performance/README.md`, "TCP to `10.10.10.1` is blocked by the server's firewall"). Wyniki pomiarów są na slajdach. Podstawowa etykieta to "dwie VM na jednym laptopie, sieć host-only" (T23, `evidence/2026-12-21-t23-two-machines/figures.txt`); liczby z laboratorium (przestrzenie nazw, jedna VM) wolno pokazać tylko jako inne środowisko.

## 6. Po pokazie

1. K1: Ctrl+C (klient). K3: Ctrl+C, jeśli jeszcze działa.
2. Usuń log kluczy, jeśli został (też po przerwanym etapie B):

   ```
   rm -rf ~/keylog-demo
   ```

3. Wireshark: Edit, Preferences, Protocols, TLS: **wyczyść** pole "(Pre)-Master-Secret log filename", OK. Zamknij okno bez zapisywania przechwytywania (zapis nie wchodzi do repozytorium ani do `evidence/`).
4. Serwer: zatrzymaj i sprawdź, że wszystko wróciło:

   ```
   sudo systemctl stop busvpn-server.service busvpn-lan.service
   ```

   ```
   systemctl is-active busvpn-server.service busvpn-lan.service
   ```

   Oczekiwane: `inactive` dwa razy.

   ```
   cat /proc/sys/net/ipv4/ip_forward
   ```

   Oczekiwane: `0` (`deploy/server.md`: po zatrzymaniu `ip_forward` 0, pusty ruleset, brak `tun0` i `lan0`).
5. Kabel: jeśli skończyło się na odciętym, w oknie VB polecenie `on` z 2.2, punkt 13 (`& "C:\Program Files\Oracle\VirtualBox\VBoxManage.exe" controlvm BUS-client setlinkstate2 on`), potem na kliencie `ip -br addr show enp0s8` (adres `192.168.56.20/24`; NetworkManager przywraca go sam po chwili).
6. **Przywróć `demo-revoke` na następny przebieg** (po każdej próbie, i przed pokazem, jeśli ostatnia próba go unieważniła). Procedura jest w `deploy/klient.md`, rozdział 6 (6.6 do 6.8), tu tylko skrót:

   Serwer:

   ```
   cd /home/beton/VPN-TLS-server/bus-vpn && deploy/demo-bundle.sh
   ```

   Oczekiwane: `demo-revoke: re-issued (the old one was revoked), serial=...`. Nie trzeba restartu serwera ani nowej CRL (nowy certyfikat ma nowy numer seryjny).

   Klient (`umask 077` w tym terminalu do końca):

   ```
   umask 077
   ```

   ```
   mkdir ~/busvpn-demo-bundle && cd ~/busvpn-demo-bundle
   ```

   ```
   scp beton@192.168.56.10:/home/beton/busvpn-bundles/busvpn-demo.tar .
   ```

   ```
   tar -xf busvpn-demo.tar && cd busvpn-demo
   ```

   ```
   sudo ./install-demo.sh
   ```

   ```
   cd ~ && rm -rf ~/busvpn-demo-bundle
   ```

   Na serwerze po ostatniej próbie: `rm ~/busvpn-bundles/busvpn-demo.tar` (tar ma klucze prywatne).
7. Zapisz wynik w protokole próby (sekcja 8) od razu, póki pamiętasz.

## 7. Pytania, których można się spodziewać

Odpowiedzi są krótkie, pełne dane są w wymienionych plikach. Liczby z laboratorium (przestrzenie nazw, jedna VM) nie są liczbami sieciowymi.

**1. Dlaczego TCP, a nie UDP?**
Temat i specyfikacja fazy 1 zakładają połączenie TCP zabezpieczone TLS (R3), a DTLS i każdy transport UDP są poza zakresem (D: "Out of scope", `docs/DECISIONS.md`). Używamy bibliotek `ssl`, `socket` i `pytun` (R2). DTLS nie ma w module `ssl` biblioteki standardowej (informacja ogólna, nie z plików projektu), więc wymagałby nowej zależności. Cena to TCP w TCP, pytanie 2.

**2. Co z TCP w TCP i opóźnieniem pod stratami (D36)?**
Przy 1% strat i 10 ms w każdą stronę średnia przepustowość tunelu (5,5 Mbit/s) jest taka jak bez tunelu (5,9; zakresy się pokrywają), ale średni czas odpowiedzi wewnątrz tunelu to 1072 ms wobec 22 ms, a w 16 z 40 sekund nie szło nic (laboratorium (przestrzenie nazw, jedna VM), `evidence/2026-12-21-t20-performance/runs/full40/summary.md`). Główne miejsce czekania wskazuje kolejka urządzenia `tun0` (500 pakietów): zamienia stratę w opóźnienie (bufferbloat). Eksperyment D36 skrócił czas do 479 ms (kolejka 64), ale przepustowość bez strat przy 10 ms spadła z 316 do 19 Mbit/s, więc nic nie wdrożono (`evidence/2026-12-21-d36-queues/runs/full/summary.md`, `docs/DECISIONS.md`, D36). Rozwiązanie (kolejka ograniczona czasem, AQM) jest poza zakresem.

**3. Co prowadzący widzi w Wiresharku i dlaczego certyfikat klienta jest bez podmiotu?**
Bez kluczy: tylko ClientHello i ServerHello, resztę (certyfikaty też) szyfruje TLS 1.3 (G5). Po wczytaniu logu kluczy: CertificateRequest, Certificate serwera (typ 11), certyfikat klienta jako CompressedCertificate (typ 25) i CertificateVerify w obu kierunkach. Typ 25 wynika z RFC 8879: CertificateRequest oferuje kompresję, a OpenSSL 3.5 odpowiada zlibem. Wireshark 4.4.19 nie rozpakowuje, więc nie pokazuje podmiotu. Skrypt T19 rozpakowuje i porównuje odcisk z plikiem (`evidence/2026-12-21-t19-captures/README.md`, V3.3, laboratorium).

**4. Co dzieje się z ruchem po zakończeniu klienta (F1)?**
Ruch do 10.10.10.0/24 i 10.10.20.0/24 idzie wtedy jawnie trasą domyślną: po zabiciu klienta w laboratorium trzy pingi były widoczne na WAN, a w T19 dziesięć żądań bez odpowiedzi (V2.3). Przyjęliśmy to jako ograniczenie, bez kill switcha: bez VPN maszyna zachowuje się jak przed jego startem i nic naszego nie zostaje. Podczas przerwy łącza klient zachowuje `tun0` i trasy, więc ruch tunelu nie wycieka (T14b, laboratorium: 0 jawnych pakietów na WAN; granice tego twierdzenia na dwóch VM: pytanie 11). Każde zakończenie klienta mówi o tym w logu. Pliki: `docs/DECISIONS.md` (F1), `evidence/2026-12-21-t19-captures/README.md` (V2.3), `evidence/2026-12-20-t17a-robustness-tests/README.md`.

**5. Dlaczego unieważnienie wymaga restartu serwera?**
Serwer czyta CRL przy każdym nowym połączeniu (D14), więc nowe połączenia unieważnionego klienta są odrzucane od razu. Już otwarta sesja nie jest przerywana, bo sprawdzenie następuje tylko w handshake'u (F3). Dlatego `publish-crl.sh` restartuje usługę: sesja się kończy, inni klienci wracają sami (w laboratorium po zabiciu i ponownym starcie serwera klient wracał po 0,9 do 1,0 s od chwili, gdy serwer nasłuchiwał, `evidence/2026-12-20-t17a-robustness-tests/README.md`). To samo dotyczy wygaśnięcia certyfikatu w trakcie sesji (F15).

**6. Po co hybrydowa wymiana kluczy X25519MLKEM768?**
To domyślne ustawienie OpenSSL 3.5 i zostawiliśmy je (D16): łączy klasyczną krzywą X25519 z mechanizmem post-kwantowym ML-KEM, więc zapis dzisiejszego ruchu nie ułatwi odszyfrowania w przyszłości (uzasadnienie ogólne, nie z plików projektu). Faza 1 opisywała ECDHE; poprawiamy to (G6). Że negocjowana jest grupa 4588 (X25519MLKEM768), widać w ServerHello (`evidence/2026-12-21-t19-captures/runs/clean2-run1/verdicts.txt`, V1.3, laboratorium; to samo na dwóch VM: `evidence/2026-12-21-t23-two-machines/runs/two-vms-2/client/verdicts.txt`, V1.3). Python 3.13 nie drukuje grupy, więc pokazujemy ją w Wiresharku.

**7. Dlaczego tylko TLS 1.3?**
Oba końce są nasze, więc nie ma z czym być kompatybilnym (D15). TLS 1.3 szyfruje certyfikaty. Przy serwerze TLS 1.2 w tym samym teście ClientHello, Certificate i wiadomości klienta są czytelne na łączu (breakage `tls12-server`: V1.1 FAIL, `evidence/2026-12-21-t19-captures/README.md`, laboratorium). Klient odmawia peera, który oferuje tylko TLS 1.2, z komunikatem.

**8. Co ogranicza przepustowość?**
Nie wiemy. Dwie VM na jednym laptopie, sieć host-only (to nie jest sieć fizyczna, a obie VM dzielą procesory laptopa). Mediana z 5 powtórzeń po 10 s, `iperf3` z klienta do hosta w sieci prywatnej 10.10.20.2 (przez tunel) i w drugą stronę (`-R`). Przebieg 2, czysty: tunel 569,1 Mbit/s (zakres 395,0 do 572,7) i 482,0 (467,8 do 556,3); bez tunelu, bezpośrednio do 192.168.56.10, 4629,8 i 4416,9 Mbit/s. Tunel to 10,9 do 12,3 % tego, co daje połączenie bez tunelu. Przebieg 1 (inny dzień, ten sam zestaw): tunel 594,5 i 536,0, bez tunelu 5004,2 i 4801,3. W przebiegu 1 zawiodła jedna kontrola serwera (SV6) przez błąd procedury (kopiowanie pliku `scp` po starcie skryptu), nie przez wyciek ruchu; wyniki obu przebiegów są pokazane obok siebie **[zapis: evidence/2026-12-21-t23-two-machines/figures.txt i README.md, dwie VM, jeden laptop, sieć host-only]**. Ping bez obciążenia: w tunelu 1,520 ms (przebieg 2) i 1,175 ms (przebieg 1), bez tunelu 0,526 i 0,315 ms. Przy działającym `iperf3` ping w tunelu to 26,85 i 12,20 ms, bez tunelu 0,33 i 0,26 ms **[zapis: ten sam plik `figures.txt`]**.

Procesor: w każdym z 15 uruchomień z tunelem bardziej obciążony z dwóch programów VPN pracuje z 94,5 do 99,6 % jednego rdzenia (przebieg 2; przebieg 1: 95,3 do 99,5) **[zapis: `figures.txt`, tabela "The busier of the two VPN programs"]**. To **nie dowodzi**, że procesor ogranicza przepustowość. W przebiegu 2, w kierunku do sieci prywatnej, program serwera miał w pięciu uruchomieniach 94,5 do 98,4 %, a przepustowość od 395,0 do 572,7 Mbit/s: podobny udział procesora przy różnej przepustowości. Procesor wirtualny na wspólnym laptopie nie ma stałej szybkości (baza w przebiegu 2 jest o około 7,5 do 8 % niższa niż w przebiegu 1 bez żadnej zmiany), a niczego nie zbadano profilem ani inną liczbą rdzeni **[zapis: `evidence/2026-12-21-t23-two-machines/README.md`, "Reading the figures"]**. Pętla w każdym programie to jeden wątek Pythona.

Inne środowisko: laboratorium (przestrzenie nazw, jedna VM), 563,5 Mbit/s od klienta do sieci prywatnej i 624,8 w drugą stronę, bez tunelu około 39 000 Mbit/s w jądrze (`evidence/2026-12-21-t20-performance/runs/full40/summary.md`). Tam żaden z programów nie wykorzystuje całego rdzenia (61 do 84%), a cała VM 1,44 do 1,58 z 2 rdzeni, więc i tam dane nie dowodzą, że ogranicza procesor. Tych dwóch środowisk nie porównujemy dalej.

**9. Dlaczego jeden klient?**
To decyzja zakresu (D03): najkrótsza droga do działającego tunelu, stan jest w obiekcie sesji, więc rozszerzenie nie wymaga przepisywania. Ta sama tożsamość zastępuje starą sesję (D05), żeby klient wracający po przerwie nie czekał, aż serwer zauważy martwą sesję. Inna tożsamość dostaje "busy"; po nawiązaniu sesji "busy" jest ponawiane, bo to stan przejściowy (D35). Dwa klienty z jednym certyfikatem wypychają się (kod 4, `replaced`).

**10. Dlaczego nazwa serwera jest jawna?**
ClientHello w TLS 1.3 nie jest szyfrowany, więc rozszerzenie `server_name` (`vpn.bus.lab`) widać na łączu (T19, V1.5: ograniczenie potwierdzone, także na dwóch VM: `evidence/2026-12-21-t23-two-machines/runs/two-vms-2/client/verdicts.txt`, V1.5). Obserwator widzi, z jakim serwerem klient się łączy (adres IP i tak widzi), ale nie zawartość ani certyfikatu klienta. Ukrycie nazwy wymagałoby Encrypted Client Hello, którego nie używamy. Nazwa to skonfigurowana nazwa z certyfikatu, a nie wartość tajna (D28).

**11. Czy podczas przerwy łącza coś wycieka jawnie?**
Ruch tunelu nie. Klient zostawia `tun0` i trasy do 10.10.10.0/24 i 10.10.20.0/24, więc pakiety do sieci prywatnej czekają w kolejce urządzenia, a po powrocie połączenia klient je odrzuca (w teście z 2026-12-22: `69 packets were thrown away that waited for the tunnel` **[zapis: evidence/2026-12-22-t24-cable-cut/raw/client-terminal1.txt, dwie VM]**). TCP wewnątrz tunelu wyśle je ponownie, jeśli są jeszcze potrzebne. Poza tunelem idą tylko próby otwarcia zewnętrznego połączenia TLS z adresem samego serwera (192.168.56.10:8443): to ruch, którym tunel dopiero się nawiązuje, więc podlega zwykłemu routingowi systemu. W teście te próby kończyły się `timed out` po 10 s, bo karta host-only nie miała adresu. Przypuszczalnie szły wtedy trasą domyślną przez `enp0s3`, ale tego nie sprawdzono [DP-22]. Taka próba ujawnia, że klient szuka serwera, a nie zawartość ruchu. **Czego nie pokazano:** test z 2026-12-22 nie miał uruchomionego `tcpdump` (K3), więc nie dowodzi braku wycieku; ma to pokazać próba 1 [DP-23]. Filtr `icmp` w K3 pokaże ping, nie próby TCP. Laboratorium (przestrzenie nazw, jedna VM): podczas przerwy 0 jawnych pakietów na WAN (T14b, `evidence/2026-12-20-t17a-robustness-tests/README.md`).

### Co może wprowadzić w błąd na ekranie

- `server 10.10.10.1` w linii `connected` to adres serwera wewnątrz tunelu, nie `192.168.56.10`.
- `certificate for 'vpn.bus.lab' verified` to skonfigurowana nazwa, z którą sprawdzono certyfikat (D28); adres, z którym się łączymy, jest osobny.
- `lasted` w linii `session ended` po przerwie zawiera 15 s ciszy, zanim klient ją wykrył (test z 2026-12-22: `lasted 1 min 22 s`, `evidence/2026-12-22-t24-cable-cut/raw/client-terminal1.txt`). `connected again after N s` liczy się od `connection lost`, więc tych 15 s **nie** zawiera (w tym samym teście 71 s od `connection lost`). Liczniki w linii `session ended` liczą tylko pakiety w ramkach DATA, bez KEEPALIVE (`src/busvpn/session.py`), więc w bezczynnej sesji są bliskie zera mimo wielu minut połączenia.
- `attempt N failed: cannot reach the server ...: timed out` pojawia się około 10 s po `next attempt in ...`, bo próba trwa do limitu 10 s. Przez to pierwsza linia o niepowodzeniu przychodzi późno, a `connected again after N s` ma wartości jak 13, 27, 45 czy 71, nie 1 czy 2. `N packets were thrown away that waited for the tunnel` to pakiety z kolejki `tun0`, nie dane utracone w tunelu.
- Grupy wymiany kluczy nie wypisze Python 3.13, pokazuje ją Wireshark.
- Po `kill -9` klienta ruch idzie jawnie (F1); po Ctrl+C program wypisuje to zdanie wprost.
- Klient odrzucony przez serwer widzi alerty niejednoznaczne ("expired" i "unknown CA" mogą też znaczyć wygasłą lub niepełną CRL na serwerze); dokładny powód jest w dzienniku serwera.
- Alert "revoked" jest na łączu zaszyfrowany: rekord 24 bajty danych aplikacji; z logiem kluczy to alert 44 (T19, V4.1 i V4.2).

## 8. Protokół próby

Dwie pełne próby od **zimnego startu** (obie VM wyłączone, start od T-30 z sekcji 2.2). Kryterium T24: oba przebiegi bez pomocy, każdy w planowanym czasie (10:00). Wypełniać od razu po próbie.

| | Próba 1 | Próba 2 |
| :- | :- | :- |
| Data i godzina | | |
| Od zimnego startu (tak/nie) | | |
| Kto pisał i mówił (zgodnie z 1.1) | | |
| Czas Z0 i A (plan 0:00 do 3:00) | | |
| Czas B (plan 3:00 do 5:20) | | |
| Czas C (plan 5:20 do 6:20) | | |
| Czas D (plan 6:20 do 8:00) | | |
| Czas E (plan 8:00 do 10:00) | | |
| Razem (limit 10:00) | | |
| Pominięte kroki i dlaczego | | |
| Pomoc z zewnątrz (tak/nie) | | |

| Próba | Krok | Problem | Poprawka | Naprawione w skrypcie (tak/nie) |
| :- | :- | :- | :- | :- |
| 1 | | | | |
| 1 | | | | |
| 2 | | | | |
| 2 | | | | |

Pomiary etapu E (wpisać z każdej próby; godziny hosta i gościa mogą się różnić o sekundy, więc najpierw porównaj `date` w VM z zegarem hosta; w teście z 2026-12-22 nie zapisano godzin poleceń [DP-25]; README, kontrola C4: w PowerShell `Get-Date -Format HH:mm:ss.fff` tuż przed każdym poleceniem `VBoxManage`):

| Co | Próba 1 | Próba 2 |
| :- | :- | :- |
| Godzina polecenia `off` (host) | | |
| `connection lost` w K1 i w S1 (godzina; różnica wobec `off`) | | |
| `attempt 1 failed` w K1 (godzina) i moment polecenia `on` | | |
| `ip route get 192.168.56.10` w K2 w czasie przerwy [DP-22] | | |
| K3 w czasie przerwy: ICMP poza `tun0` (tak/nie) [DP-23] | | |
| `connected again after N s` i liczba `thrown away` | | |
| S1: ponowna sesja `from 192.168.56.20` (tak/nie) [DP-21] | | |
| Którą próbą wrócił klient (2 albo 3) | | |

Dodatkowo po próbie 1 oznacz każdy [DP-n] jako potwierdzony (z wartością) lub obalony (z poprawionym tekstem) w sekcji 9.

## 9. Do potwierdzenia na próbie

| ID | Co sprawdzić |
| :- | :- |
| DP-1 | Czas od `systemctl start busvpn-server.service` do `listening`, wygląd S1 z `-o cat` na żywo. Treść linii `listening on 192.168.56.10:8443 ...` jest zapisana w T23 (`evidence/2026-12-21-t23-two-machines/runs/two-vms-2/server/journal.txt`); czasu startu nikt nie mierzył |
| DP-2 | Uprawnienia Wiresharka do przechwytywania na kliencie (grupa `wireshark`, `dumpcap`). **Konfiguracja opisana w D39 (grupa `wireshark`, odpowiedź Yes na pytanie `dpkg-reconfigure wireshark-common`); wynik `id -nG` i `dumpcap -D` bez roota nie ma zapisu w `evidence/`. Przechwytywanie z okna Wiresharka w sesji graficznej (po nowym logowaniu, czyli po zimnym starcie) zobaczymy na próbie 1** |
| DP-3 | Wireshark 4.4.19: działanie `-i enp0s8 -k -d tcp.port==8443,tls` i nazwy pól w oknie szczegółów (`server_name`, `supported_versions`, `key_share`) |
| DP-4 | Ustawienie logu kluczy w trakcie przechwytywania odszyfrowuje zapis na żywo, pierwsze połączenie zostaje nieczytelne, układ ramek (kilka wiadomości w jednej) |
| DP-5 | Plik logu kluczy utworzony przez użytkownika (0600), dopisywany przez roota, czytelny dla Wiresharka jako zwykły użytkownik; komunikat `ls` po skasowaniu |
| DP-6 | Układ wyjścia `tcpdump -A` na `tun0` i `tcpdump -e` na `any` (nazwa interfejsu w linii) |
| DP-7 | Inny ruch na `enp0s8` (mDNS, ARP) i działanie filtra 10.10.x.x ("Displayed: 0") |
| DP-8 | Tożsamości demo na kliencie: CN, daty ważności, `rogue-ca` z CN=client1 |
| DP-9 | Zdania odmowy klienta dla `expired` i `rogue-ca`, kod 4, brak linii `connected`, brak `tun0`, linia w S1 (znane tylko z testów w laboratorium) |
| DP-10 | `publish-crl.sh`: dokładne linie wyjścia, czas od polecenia do końca klienta, linie klienta po drodze, `busvpn-lan.service` wciąż działa i strona odpowiada po restarcie |
| DP-11 | Odcięcie łącza: menu VirtualBox albo `VBoxManage ... setlinkstate2`; reakcja gościa na utratę nośnika (`NO-CARRIER`, NetworkManager: adres i trasy), czy kontrola tras (D33) kończy klienta, co widzi Wireshark na `enp0s8`. **Potwierdzony raz 2026-12-22 (jeden przebieg, próba ma go powtórzyć):** `VBoxManage controlvm BUS-client setlinkstate2 off` i `on` działają i nic nie wypisują (`evidence/2026-12-22-t24-cable-cut/raw/host-powershell.txt`). Przy odcięciu NetworkManager przestawił `enp0s8` na `unavailable` (powód `carrier-changed`) i zdjął adres: `ip -br addr` pokazało `enp0s8 DOWN` bez adresu. Po przywróceniu sam uaktywnił profil `hostonly` w 0,2 s od pojawienia się nośnika (12:03:33,641 do 12:03:33,855) i adres wrócił (`.../client-terminal3.txt`). Kontrola tras (D33) nie zakończyła klienta (`.../client-terminal1.txt`). Plan A (kabel) działa, plan C (netem) zostaje zapasem. **Otwarte:** menu VirtualBox (sposób B, niesprawdzony), `NO-CARRIER` w `ip -br link`, widok Wiresharka na `enp0s8` w czasie przerwy |
| DP-12 | Czasy między VM: wykrycie przerwy (około 15 s), powrót po przywróceniu kabla. **Potwierdzony raz 2026-12-22:** wykrycie po 15 s ciszy po obu stronach, klient `connection lost` o 12:02:25,436, serwer o 12:02:25,439 (`.../client-terminal1.txt`, `.../server-journal.txt`); powrót `connected again after 71 s without a tunnel` o 12:03:36,585, 2,7 s po powrocie adresu karty, bo klient czekał na koniec pauzy 16 s. Powrót po przywróceniu według E4: DP-20 |
| DP-13 | `ping 10.10.20.2` przez tunel między VM; wyjście `ping -O`. **Potwierdzony 2026-12-22:** `64 bytes from 10.10.20.2: icmp_seq=1 ttl=63 time=1.04 ms`, w przerwie `no answer yet for icmp_seq=17` i kolejne, odpowiedzi znów od `icmp_seq=100` (`.../client-terminal2.txt`); także T23, V2.1: 10 z 10 pingów do 10.10.20.2 (`evidence/2026-12-21-t23-two-machines/runs/two-vms-2/client/verdicts.txt`) |
| DP-14 | `sudo` na kliencie pyta o hasło, znacznik czasu osobny na terminal; blokada ekranu VM |
| DP-15 | Układ ekranów, rozdzielczość rzutnika, czcionki, tryb okna VM, zmiana osoby przy klawiaturze. Liczba laptopów jest ustalona (D39: jeden laptop z Windows i rzutnik) |
| DP-16 | Czasy kroków i całości (limit 10:00) |
| DP-17 | Plan C: `sch_netem` na kliencie, `tc qdisc add dev enp0s8 root netem loss 100%`. Tylko zapas, bo plan A (kabel) zadziałał 2026-12-22 |
| DP-18 | Dodatek D2: pakiety do 10.10.20.2 po zatrzymaniu klienta wychodzą jawnie przez `enp0s3`. Na dwóch VM potwierdził to tshark w T23 (V2.3); polecenia K3 z dodatku jeszcze nie uruchomiono |
| DP-19 | Dodatek D3: odszyfrowany rekord pokazuje `01`, długość i pakiet IPv4 |
| DP-20 | E4, propozycja: po `connection lost` w K1 policzyć do około 10 i przywrócić kabel (około 25 s po odcięciu); najpóźniej zaraz po `attempt 1 failed: ... timed out` i `next attempt in 2 s` (około 26 s po odcięciu). Okno około 4 s (adres wraca między około 23,5 a 28,0 s po odcięciu), w którym model daje ten sam wynik przy obu odczytach DP-21. Oczekiwane: próba 2 udana, `connected again after 13 s without a tunnel`, około 28 s po odcięciu. Po ominięciu okna następna okazja jest po około 14 s (próba 3, `after 27 s`). Sprawdzić, ile naprawdę trwa liczenie do 10 plus polecenie. Wariant do wypróbowania, nie plan: przywrócenie w trakcie próby 1, 16 do 22 s po odcięciu (zależy od DP-21). Wartości obliczone z `evidence/2026-12-22-t24-cable-cut/raw/client-terminal1.txt` i z modelu w `evidence/2026-12-22-t24-cable-cut/README.md` (sekcje 8b i 9, kontrole C3 i C4) oraz `timeline.txt`, w żadnym przebiegu nie zmierzone |
| DP-21 | E4, E5, niewiadoma: kabel przywrócony w trakcie trwającej próby. Czy SYN wysłany z adresem źródłowym `enp0s3` (bo `enp0s8` nie miał adresu) zostaje powtórzony przez `enp0s8`, i co wtedy widzi serwer. Sprawdzić w S1, że ponowna sesja przychodzi `from 192.168.56.20`. W teście z 2026-12-22 tak było (`from 192.168.56.20:32936`, `evidence/2026-12-22-t24-cable-cut/raw/server-journal.txt`), ale próba zaczęła się już po powrocie adresu, więc przypadek przywrócenia w trakcie próby pozostaje otwarty (README, sekcja 8b, kontrole C2 i C3) |
| DP-22 | E3, wniosek, nie pomiar: w czasie przerwy próby klienta idą trasą domyślną (`enp0s3`), bo `enp0s8` nie ma adresu (powód `timed out`, a nie `unreachable`). Sprawdzić w K2 w czasie przerwy: `ip route get 192.168.56.10` (README, sekcja 8a, kontrole C1 i C2) |
| DP-23 | E3: K3 w czasie przerwy (`sudo tcpdump -ni any -e icmp`): żądania tylko z interfejsem `tun0`, brak ICMP na `enp0s3` i `enp0s8`; co pokazuje WS na `enp0s8`. Test z 2026-12-22 nie uruchamiał K3, więc brak wycieku na dwóch VM nie jest jeszcze pokazany (README, sekcja 8c, kontrola C9) |
| DP-24 | 2.2, punkt 13: historia PowerShell. Czy po wykonaniu `off` i `on` w przygotowaniu dwa razy strzałka w górę daje na scenie najpierw `off`, a po nim `on`, i czy okno VB ma wtedy fokus |
| DP-25 | Godziny poleceń `off` i `on` na hoście wobec logu klienta: opóźnienie od polecenia do ostatniej ramki, do wpisu NetworkManagera i do nośnika po `on`. W teście z 2026-12-22 wpis `unavailable` (12:02:18,8) jest o 8,4 s późniejszy niż początek ciszy z logu klienta (12:02:25,436 minus 15 s = 12:02:10,4). Przyczyny nie ustalono w całości: dokumentacja NetworkManagera 1.52.1 podaje `carrier-wait-timeout` 6000 ms, co tłumaczyłoby 6 s, jeśli klient ma wartość domyślną (nie sprawdzono); pozostałe 1,4 do 2,4 s jest nieznane (README, sekcja 9, "The gap between the last frame and the carrier event"; kontrole C4 i C6; `timeline.txt`, sekcja 2). Godzin poleceń nie zapisano |
| DP-26 | A4: dokładny wydruk `ip route get 10.10.20.2` na kliencie (`10.10.20.2 dev tun0 src 10.10.10.2 uid 1000`, w drugiej linii `cache`). V2.1 z T23 potwierdza tylko, że trasa prowadzi przez `tun0` |
| DP-27 | A5: `ping -c 3 10.10.10.1` na dwóch VM (3 z 3, czasy). Zapora przepuszcza taki ping (`deploy/server-net.sh`), ale w `evidence/` nie ma jego wyniku z dwóch maszyn |

## 10. Źródła

| Co | Plik |
| :- | :- |
| Decyzje, ograniczenia F1, F3, F15, D14 do D16, D32 do D38 | `docs/DECISIONS.md` |
| Konfiguracja Wiresharka i paczki klienta na dwóch VM | D37, D39 w `docs/DECISIONS.md`; `deploy/klient.md`, rozdział 3 |
| Test odcięcia kabla 2026-12-22 (dwie VM, jeden przebieg) | `evidence/2026-12-22-t24-cable-cut/README.md` (osie czasu, model momentu przywrócenia w sekcji 9, kontrole na próbę C1 do C10), `timeline.txt`, `raw/` (`client-terminal1.txt` log klienta, `client-terminal2.txt` ping, `client-terminal3.txt` `ip`, `nmcli` i dziennik NetworkManagera, `host-powershell.txt`, `server-journal.txt`) |
| Pomiary i kontrole na dwóch VM (T23); etykieta: dwie VM na jednym laptopie, sieć host-only | `evidence/2026-12-21-t23-two-machines/figures.txt`, `README.md`, `runs/two-vms-2/` (przebieg czysty), `runs/two-vms/` |
| Serwer: polecenia, jednostki, odwoływanie, ograniczenia | `deploy/server.md` |
| Klient, tożsamości demo, przywracanie `demo-revoke` | `deploy/klient.md` (rozdziały 3, 4, 6) |
| VirtualBox: Adapter 2, zegary | `deploy/virtualbox.md` |
| Kłopoty, o które mogą zapytać | `docs/DIFFICULTIES.md` (m.in. "A refusal that cannot be seen", "A revoked client looks accepted to openssl s_client", "The client's certificate is not where the plan said", "NetworkManager assumes tun0", "One queue length cannot serve both loss and no loss") |
| Co pokazuje Wireshark, filtry | `evidence/2026-12-21-t19-captures/README.md` i `runs/clean2-run1/` |
| Przerwa łącza i powrót, laboratorium | `evidence/2026-12-20-t17a-robustness-tests/README.md` |
| Wydajność, laboratorium | `evidence/2026-12-21-t20-performance/runs/full40/summary.md` |
| Kolejki, D36, laboratorium | `evidence/2026-12-21-d36-queues/runs/full/summary.md` |
| Zdania odmowy (laboratorium) | `tests/integration/test_identity.py` (docstring), `src/busvpn/tls.py` |
| Opcje klienta i kody wyjścia | `busvpn client --help`, `src/busvpn/cli.py` |
| VirtualBox: odłączanie adaptera | polecenie z hosta potwierdzone 2026-12-22: `evidence/2026-12-22-t24-cable-cut/raw/host-powershell.txt`; podręcznik VirtualBox 7.2, tabela ikon paska stanu ("Right-click to connect or disconnect a network adapter", sposób B, niesprawdzony); `VBoxManage controlvm ... setlinkstateN on\|off` z podręcznika VBoxManage |
