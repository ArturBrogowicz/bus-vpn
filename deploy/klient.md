# Klient VPN na drugiej maszynie (T22)

Cel: na maszynie `BUS-client` działa klient VPN i łączy się z serwerem z T21 (`192.168.56.10:8443`). Kryterium T22: na kliencie `curl http://10.10.20.2/` działa tylko wtedy, gdy klient VPN jest uruchomiony. Instalacja nie uruchamia niczego sama i nie zmienia sieci klienta (karty, tras, zapory, NetworkManagera, sysctl), więc jest bezpieczna także przez SSH. Cofnięcie to jedno polecenie (rozdział 5).

Znaczniki jak w `deploy/virtualbox.md`: **[serwer]** to `BUS-server`, **[klient]** to `BUS-client`. Serwer opisuje `deploy/server.md`.

**Sprawdzone na serwerze (etap 1, bez roota i bez sieci):** `bash -n` i `shellcheck` czyste dla trzech skryptów; skrypty sprawdzono z certyfikatem `client1`, a prawdziwą paczkę dla `bus-client` zbudowano 2026-12-21: `client-bundle.sh` tworzy paczkę z 24 wpisami, bez żadnego klucza CA, a klucz klienta ma w niej tryb 0600; odmawia dla złej nazwy, dla klucza CA podstawionego za klucz klienta, dla dowiązania symbolicznego, dla unieważnionego klienta i dla pliku zakazanego w `src/`, i w żadnym z tych przypadków nie zostawia paczki; `client.toml` z paczki wczytuje się ładowarką projektu i wskazuje `192.168.56.10` i `vpn.bus.lab`. **Niesprawdzone:** `install-client.sh` i `uninstall-client.sh` nie były jeszcze uruchomione (wymagają roota i klienta); komunikaty `apt` i `pip` na kliencie; zachowanie NetworkManagera z `tun0` na kliencie (na serwerze jest opisane w `deploy/server.md`); czy użytkownik klienta może zalogować się przez `scp` na serwer.

## Co zostanie na kliencie

| Gdzie | Co | Właściciel, tryb |
| :- | :- | :- |
| pakiety Debiana | `python3-venv`, `curl`, `tcpdump`, `tshark`, `iperf3`; z opcją `--wireshark` także `wireshark` | |
| `/opt/busvpn/` | `venv/` (projekt, nieedytowalny, i `python-pytun` w wersji z serwera), `uninstall-client.sh` | root:root, 0755 |
| `/etc/busvpn/` | `client.toml`, `ca.crt`, `client.chain.crt` | root:root, 0644 |
| `/etc/busvpn/client.key` | klucz prywatny klienta | root:root, 0600 |
| `/etc/busvpn/demo/` | tylko po rozdziale 6: trzy dodatkowe tożsamości do pokazu na żywo (`NAZWA.chain.crt` 0644, `NAZWA.key` 0600) | root:root, 0755 |

Żadnej usługi, autostartu ani wpisu w systemie poza tym. Klient działa tylko wtedy, gdy uruchomisz go ręcznie, i potrzebuje roota (urządzenie `tun0`, trasy). Nie ma kluczy CA, listy CRL ani niczego z `pki/bad/`: klient nie czyta CRL, sprawdza serwer po nazwie `vpn.bus.lab` i łańcuchu do root CA.

## 1. Przygotowanie [serwer]

1.1. Zrób paczkę dla klienta `bus-client`, czyli własnego certyfikatu maszyny klienckiej (CN=bus-client, wystawiony przez `scripts/pki/issue.sh pki bus-client`):

```
cd /home/beton/VPN-TLS-server/bus-vpn
```

```
deploy/client-bundle.sh bus-client
```

Oczekiwane: `bundle for 'bus-client' (checked: key matches, chain verifies for a client with the CRLs, no CA key)`, plik `/home/beton/busvpn-bundles/busvpn-client-bus-client.tar` (tryb 600), a na końcu gotowe polecenie `scp` do wklejenia w 2.2 i dwie rzeczy do porównania na kliencie: odciski kluczy SSH serwera (`ECDSA`, `ED25519`, `RSA`) oraz linia `sha256sum` paczki. Zostaw je na ekranie do kroków 2.2 i 2.3 (każde uruchomienie skryptu daje paczkę z inną sumą, więc porównuj z ostatnim). Skrypt odmawia, gdy klucz nie pasuje do certyfikatu, certyfikat jest unieważniony albo coś zakazanego (klucz CA, `root-ca.pass`, plik z `bad/`) miałoby wejść do paczki. Inny klient: `scripts/pki/issue.sh pki NAZWA`, potem `deploy/client-bundle.sh NAZWA`. Jeden certyfikat to jedna maszyna: dwa klienty z tym samym certyfikatem wypychają się nawzajem (kod wyjścia 4). Dlatego maszyna kliencka ma `bus-client`, a `client1` zostaje do testów na serwerze (np. `openssl s_client`).

1.2. Uruchom serwer i sprawdź, że słucha:

```
sudo systemctl start busvpn-server.service
```

```
sudo ss -tlnp | grep 8443
```

```
curl -s http://10.10.20.2/ | grep h1
```

Oczekiwane: jedna linia z `192.168.56.10:8443` i `<h1>BUS VPN: private LAN</h1>` (strona z sieci za serwerem, widoczna z serwera bez tunelu). Serwer ma działać przez cały test.

## 2. Instalacja [klient]

Instalacja potrzebuje internetu przez pierwszą kartę (mostkowaną): `apt` i `pip` pobierają pakiety. Sam klient VPN go nie potrzebuje.

2.1. Sprawdź warunki:

```
ping -c 3 192.168.56.10
```

```
date -u '+%Y-%m-%d %H:%M:%S UTC'; timedatectl | grep -E 'System clock|NTP service'
```

```
python3 -c 'import urllib.request as u; print(u.urlopen("https://pypi.org", timeout=5).status)'
```

Oczekiwane: `0% packet loss`; czas UTC zgodny z `date -u` na serwerze (kilka minut różnicy nie szkodzi, doba tak: certyfikaty są ważne od doby wstecz; poprawka w kroku 5.5 `deploy/virtualbox.md`); `200`.

2.2. Pobierz paczkę. `umask 077` ustaw w tym terminalu i zostań w nim do końca instalacji: domyślne umask 0002 tego Debiana dałoby kluczowi tryb 0664, a program odmawia takiego pliku.

```
umask 077
```

```
mkdir ~/busvpn-bundle && cd ~/busvpn-bundle
```

```
scp beton@192.168.56.10:/home/beton/busvpn-bundles/busvpn-client-bus-client.tar .
```

Przy pierwszym połączeniu `scp` pyta o odcisk klucza serwera (`ED25519 key fingerprint is SHA256:...`). **Zanim odpowiesz `yes`, porównaj ten odcisk z odciskiem tego samego typu, który `client-bundle.sh` wypisał na serwerze w 1.1** (linia z `(ED25519)`; gdyby zniknęła z ekranu, na serwerze: `ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub`). Zgadza się co do znaku: wpisz `yes` i podaj hasło użytkownika `beton` z serwera. Różni się: wpisz `no`, nic nie pobieraj i sprawdź, czy `192.168.56.10` to na pewno `BUS-server`. Gdy `scp` o nic nie pyta (maszyna zna już serwer z `~/.ssh/known_hosts`), nie ma czego porównywać; komunikat `REMOTE HOST IDENTIFICATION HAS CHANGED` oznacza stop. Oczekiwane: plik `busvpn-client-bus-client.tar` w bieżącym katalogu (`ls -l`, około 200 kB). Gdy `scp` z klienta nie działa, przenieś plik przez hosta (`scp` z serwera na hosta, potem z hosta na klienta) i usuń go na hoście po instalacji: ma w sobie klucz.

2.3. Sprawdź sumę, rozpakuj i zainstaluj. **Zanim rozpakujesz**, porównaj sumę z linią `sha256sum` wypisaną na serwerze w 1.1:

```
sha256sum busvpn-client-bus-client.tar
```

Oczekiwane: ta sama linia (64 znaki szesnastkowe i nazwa pliku) co na serwerze; gdyby zniknęła z ekranu, na serwerze: `sha256sum ~/busvpn-bundles/busvpn-client-bus-client.tar`. Inna: nie rozpakowuj, usuń plik i zrób paczkę jeszcze raz (1.1). Paczka niesie certyfikat głównego CA, któremu klient będzie ufał, i kod, który uruchomi root, więc musi to być dokładnie ta paczka, którą zrobił serwer.

```
tar -xf busvpn-client-bus-client.tar && cd busvpn-client-bus-client
```

```
sudo ./install-client.sh
```

Oczekiwane: od jednej do kilku minut (pakiety z `apt`, potem `pip`), bloki `packages`, `/opt/busvpn`, `/etc/busvpn`, `checks` i na końcu:

```
  client.toml, certificate, key and CA are accepted: server 192.168.56.10:8443, name 'vpn.bus.lab'
  busvpn runs; only root can write /opt/busvpn and /etc/busvpn
installed, not started. Next:
```

Skrypt najpierw sprawdza, a dopiero potem zmienia: odmawia na serwerze (są tam pliki serwera), przy certyfikacie, który teraz nie jest ważny (np. spóźniony zegar), i przy kluczu, który nie pasuje do certyfikatu. Można go uruchomić ponownie w każdej chwili (po błędzie sieci też): kończy w tym samym stanie. Opcjonalnie Wireshark z interfejsem graficznym: `sudo ./install-client.sh --wireshark`.

2.4. Sprawdź pliki:

```
sudo ls -l /etc/busvpn
```

Oczekiwane: `ca.crt`, `client.chain.crt`, `client.toml` z `-rw-r--r-- root root` i `client.key` z `-rw------- root root`.

2.5. Usuń paczkę, bo ma w sobie klucz prywatny. Skrypt wypisał dokładne polecenia; przy ścieżkach z tej instrukcji:

```
cd ~ && rm -rf ~/busvpn-bundle
```

```
ls ~/busvpn-bundle
```

Oczekiwane: `No such file or directory`. Na serwerze usuń drugą kopię po udanym teście z rozdziału 3: `rm ~/busvpn-bundles/busvpn-client-bus-client.tar`. Klucz zostaje też w `pki/clients/bus-client.key` na serwerze, tam jest jego miejsce.

## 3. Pierwszy test [klient]

Dwa terminale na kliencie: T1 dla klienta VPN (zajęty do końca testu), T2 do poleceń. Przez SSH to dwie sesje; zamknięcie sesji T1 kończy klienta.

3.1. **[T2]** Przed startem sieć za serwerem jest niedostępna:

```
curl --max-time 5 http://10.10.20.2/
```

Oczekiwane: błąd, najpewniej `curl: (28) Connection timed out after 5001 milliseconds`. Jeśli pojawi się strona, nie idź dalej: tabela w rozdziale 4.

3.2. **[T1]** Uruchom klienta:

```
sudo /opt/busvpn/venv/bin/busvpn client --config /etc/busvpn/client.toml
```

Oczekiwane: po sekundzie lub dwóch jedna linia (godzina i szyfr mogą być inne), po niej cisza, czyli klient działa:

```
2026-12-21 16:40:02,123 INFO connected to 192.168.56.10:8443 (certificate for 'vpn.bus.lab' verified, TLSv1.3 TLS_AES_256_GCM_SHA384) as 10.10.10.2, tunnel 10.10.10.0/24, server 10.10.10.1, MTU 1400, networks behind it: 10.10.20.0/24
```

`server 10.10.10.1` to adres serwera wewnątrz tunelu, nie `192.168.56.10`. `certificate for 'vpn.bus.lab' verified` oznacza nazwę, z którą sprawdzono certyfikat serwera. Linia `WARNING` o regułach polityki przed nią nie powinna się pojawić na zwykłym systemie (D33); jeśli jest, zapisz jej treść.

3.3. **[T2]** Tunel działa:

```
ip route get 10.10.20.2
```

```
ping -c 3 10.10.10.1
```

```
curl --max-time 5 http://10.10.20.2/
```

Oczekiwane: trasa przez `dev tun0`; `3 packets transmitted, 3 received, 0% packet loss`; strona z `<h1>BUS VPN: private LAN</h1>`. **[serwer]** widzi sesję:

```
sudo journalctl -u busvpn-server.service -n 5 --no-pager
```

Oczekiwane: `session started: 'bus-client' from 192.168.56.20, address 10.10.10.2, TLSv1.3 ...`.

3.4. **[T1]** Zakończ klienta przez Ctrl+C. Oczekiwane: ostatnie dwie linie

```
... INFO stopped on request
... INFO The VPN has stopped: traffic for 10.10.10.0/24, 10.10.20.0/24 is not protected now
```

Drugie zdanie jest prawdziwe i zamierzone: po zakończeniu klienta nic nie chroni ruchu do tych sieci. **[T2]** Tunelu już nie ma:

```
curl --max-time 5 http://10.10.20.2/
```

```
ip -br link show tun0
```

Oczekiwane: `curl` kończy się błędem jak w 3.1, a druga komenda pisze `Device "tun0" does not exist.`

**Kryterium T22 jest spełnione, gdy:** 3.1 daje błąd, 3.3 daje stronę i ping, 3.4 znowu daje błąd. Po teście **[serwer]**: `sudo systemctl stop busvpn-server.service busvpn-lan.service`.

## 4. Gdy coś nie działa

Komunikaty klienta są po angielsku, dokładnie takie, jakie wypisuje program. Kod wyjścia: `echo $?` zaraz po zakończeniu (3: pierwsza próba się nie udała i serwer nie powiedział "nie"; 4: serwer powiedział "nie"; 2: zły plik; 1: inna awaria).

| Komunikat lub objaw | Przyczyna | Co zrobić |
| :- | :- | :- |
| `the certificate of bus-client is not good now: ... not yet valid` (instalacja), `The peer's certificate was refused: it is not valid yet` albo `The peer refused our certificate: it has expired or is not valid yet` | Zegary obu maszyn różnią się o ponad dobę (certyfikaty są ważne od doby przed wystawieniem) | `date -u` na obu maszynach; popraw zegar klienta według 5.5 w `deploy/virtualbox.md`; uruchom klienta jeszcze raz |
| `The peer refused our certificate: it has been revoked.` | Certyfikat klienta jest na liście CRL serwera (`deploy/publish-crl.sh`) | Wystaw nowy: `scripts/pki/issue.sh pki NAZWA`, nowa paczka, nowa instalacja |
| `The peer's certificate was refused: it was not issued by our root CA ...` albo `... does not match the configured server name`; `The peer refused our certificate: ... the peer does not trust the CA that issued it; or the server's CRL file is incomplete` | Paczka pochodzi z innego PKI niż to na serwerze | `sha256sum /etc/busvpn/ca.crt` na obu maszynach musi dać to samo; jeśli nie, zrób nową paczkę z tego `pki/`, którego używa serwer, i zainstaluj ponownie |
| `cannot reach the server 192.168.56.10:8443: ...` (kod 3) | Serwer nie działa, albo karta `enp0s8` klienta nie ma adresu | **[serwer]** `systemctl is-active busvpn-server.service`; **[klient]** `ping -c 3 192.168.56.10`, `ip -br addr show enp0s8` |
| `the server is busy, another client is connected` (kod 4) | Serwer obsługuje jednego klienta naraz (D03), a inny jest połączony | **[serwer]** `sudo journalctl -u busvpn-server.service -n 20 --no-pager`: kto jest połączony; pozostały klient musi się rozłączyć, albo `sudo systemctl restart busvpn-server.service` |
| `the server replaced this connection by a newer one` (kod 4) | Drugi klient z tym samym certyfikatem: `bus-client` uruchomiony dwa razy (na tej samej lub na innej maszynie). `client1` jest do testów na serwerze, żeby nie wypychał klienta z maszyny klienckiej | Zostaw jednego. Osobna maszyna, osobny certyfikat |
| `a policy rule was added: ...`, `cannot route 10.10.20.0/24 into the tunnel: this machine already has a route ...`, albo `The VPN has stopped: ...` po zdaniu o błędzie komendy `ip` | Coś na kliencie zmieniło trasy lub reguły (NetworkManager, inny VPN, ręczna trasa); klient kończy się celowo, bo ruch mógłby iść bez szyfrowania (D33) | Przeczytaj, którą regułę lub trasę wymienia komunikat (`ip rule`, `ip route`), usuń przyczynę i uruchom klienta jeszcze raz. Jeśli kończy się sam, gdy nikt niczego nie robi: zapisz godzinę, `sudo journalctl -u NetworkManager --since '-5 min'` i zgłoś (sprawdza to T23: odnowienia DHCP) |
| Połączone, ale `ping 10.10.10.1` lub `curl` wiszą | Zapora klienta blokuje ruch wychodzący (rzadko: ruch zaczyna klient, więc blokada ruchu przychodzącego nie przeszkadza) albo zapora serwera | **[klient]** `sudo nft list ruleset`: pusty oznacza brak zapory; `sudo ufw status` (jeśli jest). **[serwer]** `sudo deploy/server-net.sh status`. Nie zgaduj: jeśli coś jest aktywne, wyślij wynik |
| `curl` w 3.1 pokazuje stronę, choć klient nie działa | Inna trasa do 10.10.20.0/24 na kliencie albo `tun0` został po poprzednim uruchomieniu | `ip route get 10.10.20.2` i `ip -br link show tun0`. Dopóki `curl` pokazuje stronę bez klienta, test niczego nie dowodzi: znajdź trasę i usuń jej przyczynę |
| `... can be written by group or others (mode 0664)` albo `... is accessible to group or others` | Pliki w `/etc/busvpn` zostały skopiowane ręcznie (umask 0002) | Nie kopiuj ręcznie: uruchom `sudo ./install-client.sh` z rozpakowanej paczki ponownie |
| `Operation not permitted`, brak `/dev/net/tun` | Klient uruchomiony bez `sudo`; brak modułu `tun` | `sudo` przed poleceniem; `sudo modprobe tun` |
| `apt-get` lub `pip` pisze o braku połączenia, `Could not get lock` | Brak internetu na pierwszej karcie; aktualizator systemu trzyma blokadę `dpkg` | Sprawdź `ping -c 1 deb.debian.org`; blokadę skrypt czeka do 2 minut; po błędzie uruchom `sudo ./install-client.sh` jeszcze raz |

## 5. Odinstalowanie [klient]

```
sudo /opt/busvpn/uninstall-client.sh
```

```
ls /opt/busvpn /etc/busvpn
```

Oczekiwane: `removed  /opt/busvpn`, `removed  /etc/busvpn` (razem z `/etc/busvpn/demo/` z rozdziału 6), `uninstalled: ...`, lista pakietów, które zostają (`sudo apt-get remove ...` wykonujesz sam, jeśli chcesz); `ls` pisze dwa razy `No such file or directory`. Na samym końcu skrypt wypisuje dwa polecenia, które cofają prawa przechwytywania pakietów bez roota z D39 (wypisuje je, ale ich nie wykonuje, bo prawa nadałeś ręcznie): `sudo dpkg-reconfigure wireshark-common` (odpowiedz `No`) i `sudo gpasswd -d NAZWA wireshark` (`NAZWA` to użytkownik, który uruchomił `sudo`; zmiana grupy działa od następnego logowania). Wykonaj je po ostatniej próbie, jeśli dawałeś te prawa; sprawdzenie: `id -nG` nie wymienia już `wireshark`. Skrypt kasuje się razem z `/opt/busvpn`; uruchomiony drugi raz z innej kopii (z repozytorium albo z paczki) pisze `absent` dla obu katalogów i kończy się kodem 0. Odmawia, gdy klient jeszcze działa (zatrzymaj go Ctrl+C), i na serwerze (tam `deploy/undeploy-server.sh`). Nie dotyka sieci, NetworkManagera ani plików poza `/opt/busvpn` i `/etc/busvpn`.

## 6. Tożsamości do pokazu na żywo (T24a, D38)

Pokaz na żywo oprócz własnego certyfikatu `bus-client` używa trzech dodatkowych tożsamości. Leżą w `/etc/busvpn/demo/` i są używane z opcjami `--cert` i `--key`, które zastępują `cert` i `key` z `/etc/busvpn/client.toml`. Instalacja niczego nie uruchamia i nie zmienia sieci klienta (jak w rozdziale 2). Wymaga zakończonej instalacji z rozdziału 2 i odmawia na serwerze.

| Nazwa | Skąd | Co pokazuje | Co pisze klient (kod wyjścia 4) |
| :- | :- | :- | :- |
| `demo-revoke` | wystawiony przez `scripts/pki/issue.sh pki demo-revoke` | łączy się, potem jest unieważniany na żywo przez `deploy/publish-crl.sh demo-revoke` na serwerze: otwarta sesja się kończy, a następna próba jest odrzucona | `The peer refused our certificate: it has been revoked.` |
| `expired` | `pki/bad/expired` | odrzucony: certyfikat wygasł | `... it has expired or is not valid yet` |
| `rogue-ca` | `pki/bad/rogue-ca` | odrzucony: certyfikat wystawiło obce CA | `... the peer does not trust the CA that issued it ...` |

Pliki na kliencie: katalog `/etc/busvpn/demo/` (root:root, 0755), w nim dla każdej nazwy `NAZWA.chain.crt` (root, 0644) i `NAZWA.key` (root, 0600). Nie ma w nim klucza CA ani listy CRL. Zdania klienta pochodzą z testów w laboratorium namespace (`tests/integration/test_identity.py`); na dwóch maszynach nie były jeszcze sprawdzane.

6.1. **[serwer]** Zrób paczkę:

```
cd /home/beton/VPN-TLS-server/bus-vpn
```

```
deploy/demo-bundle.sh
```

Oczekiwane: `demo-revoke: kept, serial=...` (certyfikat jest ważny i zostaje) albo `demo-revoke: re-issued (the old one was revoked), serial=...` (był unieważniony lub brakowało go, więc wystawiono nowy), potem `expired:  refused, certificate has expired`, `rogue-ca: refused, self-signed certificate in certificate chain`, plik `/home/beton/busvpn-bundles/busvpn-demo.tar` (tryb 600, 8 wpisów), gotowe polecenie `scp` oraz odciski kluczy SSH serwera i linię `sha256sum` paczki do porównania w 6.2. Skrypt sprawdza przed zapakowaniem: klucz pasuje do certyfikatu, żaden certyfikat nie jest certyfikatem CA (więc żaden klucz nie jest kluczem CA), `demo-revoke` przechodzi weryfikację z głównym CA i aktualną CRL, a `expired` i `rogue-ca` są odrzucone dokładnie z tych powodów, które pokaz ma pokazać (zła tożsamość, która nagle by przechodziła, nic by nie pokazała). Przy błędzie nie zostawia paczki, a jeśli zły jest `expired` lub `rogue-ca`, nie zmienia też PKI.

6.2. **[klient]** Pobierz i zainstaluj. Jak w 2.2: `umask 077` w tym terminalu, i zostań w nim do końca.

```
umask 077
```

```
mkdir ~/busvpn-demo-bundle && cd ~/busvpn-demo-bundle
```

```
scp beton@192.168.56.10:/home/beton/busvpn-bundles/busvpn-demo.tar .
```

Jeśli `scp` pyta o odcisk klucza serwera (tylko przy pierwszym połączeniu z tej maszyny; po rozdziale 2 zwykle nie pyta), porównaj go z odciskiem z 6.1 przed `yes`, jak w 2.2. **Zanim rozpakujesz**, porównaj sumę z linią `sha256sum` z 6.1:

```
sha256sum busvpn-demo.tar
```

Oczekiwane: ta sama linia co na serwerze; gdyby zniknęła z ekranu, na serwerze: `sha256sum ~/busvpn-bundles/busvpn-demo.tar`. Inna: nie rozpakowuj, usuń plik i zrób paczkę jeszcze raz (6.1).

```
tar -xf busvpn-demo.tar && cd busvpn-demo
```

```
sudo ./install-demo.sh
```

Oczekiwane: kilka sekund, bez `apt` i bez internetu. Bloki `/etc/busvpn/demo` (sześć linii `new  /etc/busvpn/demo/... (644 root:root)` lub `(600 root:root)`), `checks` z trzema liniami `... certificate and key are accepted by the client` i na końcu `installed, nothing started`, trzy gotowe polecenia startu i polecenia usunięcia paczki. Skrypt najpierw sprawdza, a dopiero potem zmienia: odmawia na serwerze, bez instalacji klienta, przy certyfikacie `demo-revoke`, który teraz nie jest ważny (spóźniony zegar klienta: `date -u`, jak w rozdziale 4), i gdy `expired` lub `rogue-ca` przechodziłyby weryfikację. Można go uruchomić ponownie w każdej chwili: kończy w tym samym stanie.

6.3. **[klient]** Sprawdź pliki:

```
sudo ls -ld /etc/busvpn/demo && sudo ls -l /etc/busvpn/demo
```

Oczekiwane: katalog `drwxr-xr-x root root`; trzy pliki `*.chain.crt` z `-rw-r--r-- root root` i trzy `*.key` z `-rw------- root root`.

6.4. **[klient]** Uruchomienie z daną tożsamością (to samo polecenie co zawsze, z dwiema opcjami więcej; `NAZWA` to `demo-revoke`, `expired` albo `rogue-ca`):

```
sudo /opt/busvpn/venv/bin/busvpn client --config /etc/busvpn/client.toml --cert /etc/busvpn/demo/NAZWA.chain.crt --key /etc/busvpn/demo/NAZWA.key
```

`expired` i `rogue-ca` kończą się zdaniem z tabeli wyżej i kodem 4 (`echo $?`), a `tun0` nigdy nie powstaje (`ip -br link show tun0` pisze `Device "tun0" does not exist.`). `demo-revoke` łączy się jak `bus-client` (`session started: 'demo-revoke' ...` w `journalctl` serwera); serwer obsługuje jednego klienta naraz, więc `bus-client` musi być wtedy zatrzymany.

6.5. **[klient]** Usuń paczkę, bo ma w sobie klucze prywatne:

```
cd ~ && rm -rf ~/busvpn-demo-bundle
```

```
ls ~/busvpn-demo-bundle
```

Oczekiwane: `No such file or directory`.

### Po przebiegu: przywrócenie `demo-revoke`

Pokaz próbujemy dwa razy i dajemy raz. Po każdym przebiegu `demo-revoke` jest unieważniony, więc przed następnym potrzebny jest nowy. Dwa polecenia na serwerze i jedno na kliencie:

6.6. **[serwer]** Nowy certyfikat i nowa paczka (to samo polecenie co w 6.1):

```
cd /home/beton/VPN-TLS-server/bus-vpn && deploy/demo-bundle.sh
```

Oczekiwane: `demo-revoke: re-issued (the old one was revoked), serial=...`, a w liniach `issue.sh:` numer seryjny unieważnionego certyfikatu. Stary certyfikat i klucz trafiają do `pki/clients/revoked/`. Na końcu jest nowa linia `sha256sum`, inna niż po poprzednim przebiegu (to ją porównujesz w 6.7).

6.7. **[klient]** Pobierz i zainstaluj jak w 6.2 (`mkdir`, `scp`, `sha256sum` porównana z linią z 6.6, `tar`, `sudo ./install-demo.sh`), potem usuń paczkę jak w 6.5. Instalacja wymienia `demo-revoke.chain.crt` i `demo-revoke.key`; pozostałe cztery pliki są `unchanged`.

6.8. **[serwer]** Niczego więcej nie trzeba: ani restartu serwera, ani nowej CRL. Nowy certyfikat ma nowy numer seryjny, a CRL w `/etc/busvpn/crls.pem` wymienia tylko numery unieważnionych wcześniej certyfikatów, więc nowego nie odrzuca. Sprawdzenie: numer seryjny nowego certyfikatu nie występuje na liście unieważnionych.

```
openssl x509 -in /home/beton/VPN-TLS-server/bus-vpn/pki/clients/demo-revoke.chain.crt -noout -serial
```

```
awk '/BEGIN X509 CRL/{n++} n==2' /etc/busvpn/crls.pem | openssl crl -noout -text | grep 'Serial Number'
```

Oczekiwane: pierwsze polecenie pisze `serial=...`, drugie wypisuje numery unieważnionych certyfikatów (m.in. `bad/revoked` i poprzednie `demo-revoke`); numeru z pierwszego polecenia na tej liście nie ma. Pewniejszy dowód to pierwsze połączenie z nowym `demo-revoke` (6.4): w `journalctl -u busvpn-server.service -n 5 --no-pager` jest `session started: 'demo-revoke'`.

Po ostatniej próbie **[serwer]** usuń paczkę: `rm ~/busvpn-bundles/busvpn-demo.tar` (klucze zostają w `pki/`, tam jest ich miejsce).

### Gdy coś nie działa (rozdział 6)

| Komunikat | Przyczyna | Co zrobić |
| :- | :- | :- |
| `install-demo.sh: ... exists, so this is the server VM` | Skrypt uruchomiony na serwerze | Instalacja jest na `BUS-client` |
| `install-demo.sh: ... is missing, so the client is not installed on this machine` | Brak instalacji z rozdziału 2 | `sudo ./install-client.sh` z paczki klienta, potem jeszcze raz |
| `the certificate of demo-revoke is not good now: ... not yet valid` | Zegar klienta spóźnia się o ponad dobę | `date -u` na obu maszynach, poprawka jak w rozdziale 4 |
| `the certificate of demo-revoke is not good now: unable to get local issuer certificate` | Klient ufa innemu głównemu CA niż PKI paczki | `sha256sum /etc/busvpn/ca.crt` na obu maszynach musi dać to samo |
| `demo-bundle.sh: expired: openssl says 'ok', ...` albo to samo dla `rogue-ca` | Zestaw `pki/bad/` został zmieniony: zła tożsamość przechodzi weryfikację, więc pokaz niczego by nie pokazał | `scripts/pki/check.sh pki` pokaże, co się zmieniło; nie osłabiaj sprawdzeń, tylko przywróć zestaw `bad/` |
| `demo-bundle.sh: demo-revoke: openssl says 'CRL has expired'` | Skończyła się ważność CRL (30 dni od ostatniego unieważnienia; wygasła CRL odrzuca też wszystkich klientów serwera) | Odnów ją i skopiuj do `/etc/busvpn` według `deploy/server.md` (`scripts/pki/refresh-crl.sh`, potrzebne hasło root CA), potem uruchom `deploy/demo-bundle.sh` jeszcze raz |

Cofnięcie na kliencie: `sudo rm -rf /etc/busvpn/demo` usuwa tylko tożsamości pokazu; `sudo /opt/busvpn/uninstall-client.sh` usuwa je razem z całą instalacją (rozdział 5; tam też są dwa polecenia cofające prawa przechwytywania Wireshark z D39). Instalacja z tego rozdziału nie zmienia nic poza `/etc/busvpn/demo/`.
