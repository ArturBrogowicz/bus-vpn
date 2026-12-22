# Tunel VPN oparty na TLS 1.3 (BUS, temat 7)

Zdalny dostęp do sieci prywatnej przez tunel VPN dla Linuksa, napisany w Pythonie. Klient czyta pakiety IPv4 z interfejsu TUN (wirtualne urządzenie jądra, z którego program odbiera i do którego zapisuje pakiety IP) i przesyła je do serwera przez połączenie TCP zabezpieczone TLS 1.3 z wzajemnym uwierzytelnianiem certyfikatami (mTLS). Serwer, również własny program w Pythonie, przekazuje pakiety do sieci prywatnej za nim i odsyła odpowiedzi. Zaufanie opiera się na własnej PKI (Root CA, Intermediate CA, certyfikaty końcowe), a dostęp daje ważny certyfikat, którego nie ma na liście CRL. Poza biblioteką standardową (`ssl`, `socket`, `selectors`) projekt używa tylko `python-pytun`.

Autorzy: Artur Brogowicz, Paweł Dobrosielski. Projekt zrealizowany w ramach przedmiotu „Bezpieczeństwo usług we współczesnych sieciach", Politechnika Warszawska.

```
aplikacja ─► jądro ─► tun0 ─► busvpn client ══ TLS 1.3 w TCP, port 8443 ══► busvpn server ─► tun0 ─► jądro ─► lan0 ─► 10.10.20.0/24
            (pakiety jawne)                    (pakiety zaszyfrowane)                        (pakiety jawne)
```

## Wymagania i zakres

Wymagania z fazy 1 (źródła i luki w specyfikacji: [docs/REQUIREMENTS.md](docs/REQUIREMENTS.md)):

| ID | Wymaganie | Gdzie spełnione |
| :- | :- | :- |
| R1 | Klient VPN używający TLS, w wybranym języku | `src/busvpn/client.py` (Python 3.13) |
| R2 | Linux, Python, biblioteki `ssl`, `socket`, `pytun` | cały pakiet; jedyna zależność zewnętrzna to `python-pytun` |
| R3 | Klient łączy się z serwerem przez gniazdo TCP zabezpieczone TLS | `client.py`, `tls.py` |
| R4 | mTLS; certyfikat klienta podany przy starcie | `tls.py`; opcje `--cert`, `--key` albo plik TOML |
| R5 | Klient tworzy interfejs TUN i zmienia tablicę routingu | `tun.py`, `routes.py` |
| R6 | Pakiety płyną w obu kierunkach między TUN a gniazdem TLS | `link.py`, `client.py`, `server.py` |
| R7 | Split tunnel: do `tun0` trafia tylko ruch do sieci VPN, trasa domyślna zostaje | `routes.py` |
| R8 | `10.10.10.0/24` jest na `tun0` bezpośrednio (on-link) | `tun.py` |
| R9 | Handshake TLS 1.3; łańcuch Root CA, Intermediate CA, certyfikat końcowy | `scripts/pki/`, `tls.py` |
| R10 | Testy w Wireshark: handshake się udaje, pakiety do sieci VPN są zaszyfrowane | `evidence/2026-12-21-t19-captures/`, `evidence/2026-12-21-t23-two-machines/` |
| R11 | Analiza poprawności i wydajności | testy, `evidence/2026-12-21-t20-performance/`, `evidence/2026-12-21-t23-two-machines/`, `evidence/2026-12-21-d36-queues/` |

Główne decyzje (numery odsyłają do [docs/DECISIONS.md](docs/DECISIONS.md)):

- Serwer to własny, minimalny program w Pythonie, który dzieli z klientem kod ramek i TLS (D01).
- Klient sięga do sieci prywatnej `10.10.20.0/24` za serwerem; sieć tunelu to `10.10.10.0/24`; trasa domyślna się nie zmienia (D02).
- Tylko TLS 1.3 (D15); wymiana kluczy zostaje domyślna w OpenSSL (D16).
- mTLS bez listy dozwolonych klientów: dostęp daje ważny certyfikat spoza CRL (D12, D13); CRL jest czytana przy każdym nowym połączeniu (D14).
- PKI: Root CA i Intermediate CA; obie strony ufają wyłącznie rootowi, a partner przysyła certyfikat końcowy i pośredni (D11).
- Jeden klient naraz; ta sama tożsamość zastępuje starą sesję, inna dostaje „busy" (D03, D05).
- Tylko IPv4 (D29). Nazwa serwera w certyfikacie (`vpn.bus.lab`) jest sprawdzana niezależnie od adresu, z którym klient się łączy (D28).
- Obsługa z wiersza poleceń i pliku TOML; certyfikat i klucz można podać też jako parametry (D19).

Poza zakresem: wielu klientów naraz, pula adresów i ruch między klientami; kierowanie całego ruchu i DNS przez tunel; IPv6; TLS 1.2, DTLS i transport UDP; stunnel jako składnik (występuje tylko w opisie jako porównanie); lista dozwolonych klientów, OCSP, automatyczne odnawianie certyfikatów i przerywanie otwartej sesji przy unieważnieniu; interfejs graficzny; systemy inne niż Linux.

Poprawki względem opisu z fazy 1:

- Pakiety czytane z TUN są jawne; szyfruje je dopiero TLS (opis z fazy 1 mówił o „zaszyfrowanych pakietach z TUN").
- W TLS 1.3 certyfikaty są szyfrowane, więc mTLS widać w Wiresharku dopiero z kluczami sesji. Służy do tego opcja `--keylog`, wyłącznie do laboratorium (D18).
- Wymiana kluczy to nie zwykłe ECDHE, lecz hybryda `X25519MLKEM768` (klasyczna krzywa plus ML-KEM, mechanizm odporny na komputery kwantowe), domyślna w OpenSSL 3.5.
- stunnel opakowuje strumienie TCP, a nie dowolny protokół.

## Architektura

Jeden pakiet Python, `src/busvpn/`, zawiera oba programy. Klient i serwer dzielą wszystko poza logiką sesji. Logika protokołu (ramki, stan sesji, reguły adresów) nie wykonuje operacji wejścia-wyjścia, więc testuje się ją bez roota.

### Moduły

| Moduł | Zadanie | I/O |
| :- | :- | :- |
| `framing.py` | kodowanie i dekodowanie ramek, struktura `Welcome`, limity | nie |
| `packets.py` | odczyt nagłówka IPv4 i decyzja, czy pakiet może przejść (`PacketRule`, powody odrzucenia `Drop`) | nie |
| `session.py` | stan jednej sesji: nazwa partnera, liczniki, reguły pakietów, `Heartbeat` (czas KEEPALIVE i wykrywanie martwego partnera) | nie |
| `tls.py` | jedyne miejsce z ustawieniami TLS: kontekst klienta i serwera, kontrola plików kluczy i CRL, nazwa partnera z certyfikatu, powód odmowy | pliki |
| `tun.py` | otwarcie i konfiguracja urządzenia TUN (adres, maska, MTU), wyłączenie IPv6 na tym urządzeniu | tak |
| `routes.py` | trasy klienta, odmowa startu przy konflikcie tras, `RouteWatch` (kontrola tras i reguł na żywo przez netlink) | tak |
| `link.py` | jedno połączenie TLS w pętli jednowątkowej (gniazdo nieblokujące, ograniczony bufor wyjściowy) oraz kroki wspólne obu programów: TUN do łącza, odbiór ramek z kontrolą martwego partnera, KEEPALIVE, łącze do TUN | tak |
| `server.py` | pętla serwera (jeden wątek, `selectors`): przyjmowanie połączeń, handshake z limitem czasu, zasady sesji, limity wobec obcych | tak |
| `client.py` | pętla klienta: logowanie (TCP, TLS, WELCOME), przenoszenie pakietów, ponowne łączenie z narastającą pauzą | tak |
| `linebudget.py` | limit linii logu, które mogą wywołać połączenia bez logowania | nie |
| `config.py` | wczytanie i sprawdzenie plików TOML serwera i klienta | tak |
| `cli.py` | polecenie `busvpn`: opcje, kody wyjścia, pytanie o hasło klucza | tak |

### Format ramki

TCP jest strumieniem bajtów, więc każda wiadomość niesie własną długość:

```
| typ: 1 bajt | długość ładunku: 2 bajty, big endian | ładunek: 0 do 1500 bajtów |
```

| Typ | Nazwa | Kierunek | Ładunek |
| :- | :- | :- | :- |
| 1 | DATA | oba | jeden pakiet IPv4, od 20 bajtów; pakiet dłuższy niż MTU tunelu (1400) jest odrzucany przez reguły pakietów |
| 2 | WELCOME | serwer do klienta | 12 bajtów (`!B4sB4sH`): wersja protokołu, adres klienta, długość prefiksu, adres serwera, MTU |
| 3 | KEEPALIVE | oba | pusty |
| 4 | CLOSE | oba | 1 bajt, powód: 1 zamykanie serwera, 2 zajęte (busy), 3 zastąpione (replaced), 4 błąd protokołu |

Nieznany typ albo długość niezgodna z typem kończy sesję, bo strumienia nie da się zsynchronizować ponownie. Dekoder odrzuca typ po pierwszym bajcie i długość po trzech, nie czeka na ładunek i trzyma w pamięci co najwyżej jedną niekompletną ramkę. WELCOME po zalogowaniu jest naruszeniem protokołu. Wszystko, co przychodzi z sieci, jest niezaufane także po uwierzytelnieniu.

### Przebieg sesji

1. Serwer sprawdza pliki TLS (błędny plik zatrzymuje program, zanim powstanie urządzenie), otwiera `tun0` z adresem `10.10.10.1/24` i słucha na porcie 8443. Dopóki nikt nie jest połączony, pakiety z `tun0` są odrzucane.
2. Klient łączy się przez TCP (limit 10 s) i wykonuje handshake TLS 1.3 (limit 10 s). Serwer dla każdego połączenia buduje nowy kontekst TLS, który czyta aktualną CRL (D14). Naraz w handshake może być najwyżej 8 połączeń, każde z limitem 10 s.
3. Obie strony sprawdzają certyfikaty (zakres sprawdzeń: tabela niżej). Serwer odczytuje nazwę klienta (CN) ze zweryfikowanego certyfikatu.
4. Brak aktywnej sesji: serwer przyjmuje klienta. Ta sama nazwa co aktywna sesja: stara sesja dostaje CLOSE „replaced", nowa jest przyjęta (D05). Inna nazwa: nowe połączenie dostaje CLOSE „busy".
5. Serwer wysyła WELCOME. Zakończony handshake klienta w TLS 1.3 nie dowodzi, że serwer przyjął jego certyfikat, więc dopiero WELCOME jest zalogowaniem.
6. Po WELCOME klient porównuje sieć tunelu z konfiguracją, sprawdza, że żadna trasa maszyny nie omija tunelu, otwiera `tun0`, dodaje trasy do sieci z `lan` i uruchamia kontrolę tras. Dopiero wtedy wypisuje `connected to ...`.
7. Pakiety płyną w ramkach DATA w obu kierunkach. Strona, która przez 5 s niczego nie wysłała, wysyła KEEPALIVE. Gdy przez 15 s nie nadejdzie żadna ramka (wykrywanie martwego partnera, dead peer detection), sesja jest kończona. Liczy się każda ramka, nie tylko KEEPALIVE.
8. Po zerwaniu połączenia klient zachowuje `tun0` i trasy, więc ruch do sieci prywatnej czeka w kolejce urządzenia zamiast wyjść jawnie. Próby ponawia po 1, 2, 4, 8, 16 s, potem co 30 s, każda z limitem 10 s. Rezygnuje tylko wtedy, gdy odpowiedź na pewno pochodzi od prawdziwego serwera, czyli po zakończonym handshake: certyfikat odrzucony, „replaced", naruszenie protokołu albo inne ustawienia tunelu (kod wyjścia 4, D32). Alert TLS w trakcie handshake i błędny certyfikat serwera mógłby podrobić każdy w sieci, więc są ponawiane. „Busy" kończy klienta tylko przy pierwszej próbie (D35). Pakiety zebrane w czasie przerwy są po powrocie odrzucane.
9. Trasa lub reguła polityki, która mogłaby wyprowadzić ruch prywatny poza `tun0`, kończy klienta od razu (D33).
10. Ctrl+C lub SIGTERM: klient wysyła CLOSE, zamyka `tun0` (jądro usuwa razem z nim trasy), wypisuje liczniki sesji oraz zdanie, że ruch do sieci prywatnych nie jest już chroniony. Serwer przy zatrzymaniu wysyła CLOSE „shutdown" i zamyka połączenia.

### Adresacja

| Sieć | Laboratorium (przestrzenie nazw, jedna VM) | Dwie VM |
| :- | :- | :- |
| „Publiczna" | `198.51.100.0/24` (klient `.2`) i `203.0.113.0/24` (serwer `.2`), router między nimi | host-only `192.168.56.0/24`: serwer `.10` (`enp0s8`), klient `.20` |
| Tunel `tun0` | `10.10.10.0/24`: serwer `.1`, klient `.2` | to samo |
| Sieć prywatna | `10.10.20.0/24`: serwer `.1` (`lan0`), host WWW `.2` | to samo; przestrzeń nazw `busvpn-lan` na VM serwera (D08), strona WWW na `10.10.20.2` |

Serwer słucha na porcie TCP 8443, a MTU tunelu to 1400 (zmienne w konfiguracji, od 576 do 1500). Serwer jest bramą dla hosta w sieci prywatnej, więc nie ma translacji adresów: host widzi prawdziwy adres klienta w tunelu, `10.10.10.2`. Karta mostkowana `enp0s3`, która niesie SSH i trasę domyślną, nie bierze udziału w VPN.

### Gdzie zapadają decyzje o zaufaniu

| Pytanie | Rozstrzyga | Gdzie |
| :- | :- | :- |
| Czy to nasz serwer? | klient: łańcuch do naszego roota i nazwa `vpn.bus.lab` w polu DNS certyfikatu; adres, z którym się łączy, nie jest sprawdzany (D28) | `tls.py`, w handshake |
| Czy ten klient może się połączyć? | serwer: łańcuch do roota, ważność, przeznaczenie `clientAuth`, brak na liście CRL (D12, D13) | `tls.py`, w handshake |
| Kim jest klient? | serwer: CN ze zweryfikowanego certyfikatu, nigdy z danych od klienta | `tls.py` (`peer_name`), wywołanie w `server.py` |
| Jakiego adresu klient używa? | serwer: jeden skonfigurowany adres (`client_address`), podany w WELCOME | `config.py`, `server.py` |
| Czy pakiet może przejść? | serwer: źródło to adres klienta, cel to serwer w tunelu albo sieć za nim (`lan`); w stronę klienta odwrotnie. Klient: źródło to serwer w tunelu albo sieć z `lan`, cel to własny adres; w stronę serwera odwrotnie. Dodatkowo tylko IPv4, bez opcji IP, długość zgodna z nagłówkiem, rozmiar najwyżej MTU | `packets.py` dla każdego pakietu w obu kierunkach; reguły składają `server.py` i `client.py`, stosuje je `session.py` |
| Które sieci idą do tunelu? | klient: własny plik konfiguracji (`tunnel`, `lan`). Serwer nie może wypychać tras, a sieć tunelu z WELCOME musi być taka jak skonfigurowana (D31: prefiks od /16 do /30) | `config.py`, `client.py`, `routes.py` |
| Czy trasa omija tunel? | klient: kontrola tras i reguł polityki przy każdej zmianie zgłoszonej przez jądro (D33) | `routes.py` |
| Co może wyjść z `tun0` na serwerze? | jądro: tablica nftables `busvpn`; z `tun0` tylko do `lan0` (źródło w sieci tunelu, cel w sieci prywatnej) i odpowiedzi; do samego serwera tylko ping i odpowiedzi na jego własne połączenia | `deploy/server-net.sh` |

## Bezpieczeństwo

**Ustawienia TLS** (`src/busvpn/tls.py`):

- Kontekst powstaje z `ssl.SSLContext(PROTOCOL_TLS_SERVER | PROTOCOL_TLS_CLIENT)`, a nie z `create_default_context()`: nie ładuje systemowych urzędów certyfikacji (żaden publiczny urząd nie poręczy za klienta) i nie czyta zmiennej `SSLKEYLOGFILE`.
- `minimum_version = TLSv1_3`; `CERT_REQUIRED` po obu stronach, więc klient bez certyfikatu nie przejdzie TLS; `VERIFY_X509_STRICT`; `PARTIAL_CHAIN` wyłączone, więc jedyną kotwicą zaufania jest root, a pośrednie CA pochodzi od partnera. Plik CA musi zawierać dokładnie jeden samopodpisany certyfikat.
- Serwer: `VERIFY_CRL_CHECK_CHAIN` (CRL dla każdego certyfikatu łańcucha, także pośredniego) i `num_tickets = 0`, bo wznowienie sesji pomijałoby sprawdzenie certyfikatu i CRL.
- Klient: `check_hostname` włączone, `hostname_checks_common_name = False`; liczy się tylko pole DNS (SAN), a nazwa pochodzi z konfiguracji (`server_name`).
- Szyfry i grupy wymiany kluczy zostają domyślne w OpenSSL 3.5 (D16). Uzgodniono TLS 1.3, `TLS_AES_256_GCM_SHA384` i grupę hybrydową `X25519MLKEM768` (4588): `evidence/2026-12-21-t19-captures/` (V1.3, V1.4) w laboratorium oraz `evidence/2026-12-21-t23-two-machines/runs/two-vms-2/client/verdicts.txt` na dwóch VM. Python 3.13 nie wypisuje grupy, widać ją w Wiresharku.

**Certyfikaty** (`scripts/pki/`): klucze EC P-256. Klucz Root CA jest zaszyfrowany hasłem. Klucz Intermediate CA nie ma hasła (tryb 0600 w katalogu 0700), żeby wystawiać i unieważniać certyfikaty bez roota. Certyfikat serwera ma nazwę DNS `vpn.bus.lab` i nie ma adresu IP. Zestaw negatywny `pki/bad/` (`expired`, `wrong-eku`, `revoked`, `rogue-ca`, `wrong-name` i dwie uszkodzone paczki CRL) służy testom; `create.sh` sprawdza, że każdy element jest odrzucany z właściwego powodu. Tożsamością klienta jest CN certyfikatu (1 do 64 znaków z `A-Za-z0-9._-`). Wystawienie certyfikatu jest decyzją o dostępie (D12, D13). Klucze CA leżą na VM serwera na koncie autora; usługa działa na koncie `busvpn` i nie ma do nich dostępu, a do `/etc/busvpn` i do paczki klienta nie trafiają.

**CRL.** `crls.pem` zawiera listy roota i pośredniego CA; serwer czyta je od nowa dla każdego połączenia, więc unieważnienie działa od następnego handshake bez restartu. Brak, pusta, wygasła albo niepełna CRL odrzuca wszystkich klientów (zamknięcie bezpieczne w razie błędu). Plik CRL nie może zawierać certyfikatu, a pliki CA, CRL i łańcucha nie mogą być zapisywalne dla grupy i innych. Otwarta sesja unieważnionego klienta nie jest przerywana (F3), dlatego `deploy/publish-crl.sh` po publikacji restartuje usługę. Klient nie czyta CRL, więc nie wykryje unieważnionego certyfikatu serwera.

**Serwer jako usługa** (`deploy/systemd/busvpn-server.service`): konto systemowe `busvpn`, jedyne uprawnienie `CAP_NET_ADMIN` (utworzenie `tun0` i nadanie adresu), `NoNewPrivileges`, system plików tylko do odczytu (`ProtectSystem=strict`), dostęp tylko do `/dev/net/tun` i podstawowych urządzeń, tylko gniazda `AF_INET`, bez przestrzeni nazw i pamięci jednocześnie zapisywalnej i wykonywalnej. Skrypt zapory uruchamia się z uprawnieniami roota (prefiks `+` w `ExecStartPre` i `ExecStopPost`), sam serwer nie. Pliki, którym serwer ufa (CA, CRL, łańcuch), należą do roota, więc przejęty proces nie zmieni tego, komu ufa; serwer ma własny jedynie klucz. `ProtectKernelTunables` jest wyłączone celowo, bo blokowałoby wyłączenie IPv6 na `tun0` (D34).

**Zapora serwera** (`deploy/server-net.sh`, tablica nftables `ip busvpn`): usługa nie wystartuje, jeśli `up` się nie uda. Przekazywanie IPv4 jest włączane dopiero po załadowaniu reguł i przywracane do poprzedniej wartości przy zatrzymaniu. Łańcuch `forward` przepuszcza tylko `tun0` do `lan0` (źródło w sieci tunelu, cel w sieci prywatnej) i odpowiedzi, resztę odrzuca. Łańcuch `input` przepuszcza z `tun0` tylko ping i odpowiedzi na własne połączenia serwera, adres tunelu serwera jest dostępny tylko przez `tun0`, a port 8443 jest odrzucany na interfejsach, które nie posiadają adresu docelowego (karta mostkowana, F30). Śledzenie połączeń obejmuje tylko ruch tunelu (F14). Tablica jest jedynym, co skrypt tworzy; nie czyści istniejących reguł.

**Kontrola tras klienta** (`routes.py`, D33). Przed startem klient odmawia, jeśli któraś trasa maszyny w dowolnej tablicy prowadzi do części naszych sieci inną drogą. Po starcie nasłuchuje zmian jądra przez gniazdo netlink (nie sprawdza na timerze) i kończy się, gdy ruch prywatny mógłby wyjść poza `tun0`, albo gdy zmieni się jakakolwiek reguła polityki. Chroni to przed wstrzykniętą trasą (TunnelVision, CVE-2024-3661). Reguły istniejące przy starcie są zaufane; jeśli któraś kieruje ruch do tablicy z szeroką trasą, klient tego nie zauważy, ale nazywa takie reguły w ostrzeżeniu przy starcie.

**Klucze i pliki.** Klucz prywatny, do którego mają dostęp grupa lub inni, jest odrzucany (potrzebny tryb 0600). Klucz zaszyfrowany hasłem obsługuje klient: pyta raz, tylko gdy jest terminal, i trzyma hasło w pamięci na czas ponownych połączeń; serwer nie pyta. Klucze sesji TLS zapisuje wyłącznie `--keylog`, z ostrzeżeniem, do pliku 0600 tworzonego bez podążania za dowiązaniem. `.gitignore` wyklucza `pki/`, `*.key`, `*keylog*` i przechwycenia; skan w `evidence/2026-12-21-t23-two-machines/runs/key-scan.txt` nie znalazł materiału kluczy w tym, co trafia do repozytorium.

**Ochrona przed obcymi.** Do 8 połączeń w handshake naraz, każde z limitem 10 s; gdy brakuje miejsca, zamykane jest najstarsze połączenie adresu, który zajmuje ich najwięcej. Linie logu wywołane przez połączenia bez logowania mają limit (10 w oknie 5 s), a pominięte są liczone.

**Przyjęte ograniczenia** (uzasadnienia w [docs/DECISIONS.md](docs/DECISIONS.md)):

- F1: po zakończeniu klienta (Ctrl+C, odmowa, awaria, `kill -9`) ruch do sieci prywatnych idzie jawnie trasą domyślną; nie ma kill switcha.
- F2: program zna sieć prywatną jako sieć, a nie własny adres serwera w niej (`10.10.20.1`), więc nie odgradza klienta od usług serwera; robi to wyłącznie zapora jądra z `deploy/server-net.sh`, i dlatego usługa nie startuje bez niej.
- F3, F15: unieważnienie i wygaśnięcie certyfikatu nie przerywają otwartej sesji; do końca sesji potrzebny jest restart serwera.
- F6: wielu napastników z różnych adresów nadal może wypychać handshake prawdziwego klienta, a zalew kosztuje przepustowość (jeden wątek na wszystko); to wymaga ochrony przed serwerem, jak każda usługa publiczna. F8, F9: klient z ważnym certyfikatem może zalać log pętlą logowań albo ramkami KEEPALIVE, co spowalnia pętlę serwera; odpowiedzią jest unieważnienie certyfikatu.
- F29: na VM serwera są klucze CA i logowanie SSH hasłem; w prawdziwym wdrożeniu CA jest offline, a SSH przyjmuje tylko klucze.
- Inne: późne pakiety poprzedniego klienta mogą dotrzeć do następnego (oba mają `10.10.10.2`); niekompletne fragmenty IP od posiadacza certyfikatu zajmują pamięć jądra serwera.

## Wymagania środowiska

- System: Debian 13 (trixie), jądro 6.12; narzędzia `iproute2` (`/usr/sbin/ip`), `nftables`, `systemd`, `openssl` (skrypty PKI).
- Python 3.13 (`requires-python >= 3.13`); biblioteka `ssl` oparta o OpenSSL 3.5, który daje grupę `X25519MLKEM768` (w pomiarach: Python 3.13.5, OpenSSL 3.5.10).
- Zależność uruchomieniowa: `python-pytun >= 2.4.2, < 3` (używana wersja 2.4.2). Zależności deweloperskie (`[dev]`): `pytest`, `hypothesis`, `ruff`, `mypy`.
- Do testów w laboratorium i do dowodów: `tshark`, `tcpdump`, `iperf3`, `sudo` bez hasła (`sudo -n`).
- Uprawnienia: klient wymaga roota (utworzenie `tun0` i tras). Serwer działa jako usługa systemd na koncie `busvpn` z `CAP_NET_ADMIN`; skrypty zapory i sieci prywatnej uruchamia systemd z uprawnieniami roota. Testy jednostkowe nie potrzebują roota; testy laboratoryjne wywołują `sudo -n` same.
- Środowisko demonstracyjne (D06, D07, D39): dwie maszyny VirtualBox na jednym laptopie z Windows, `BUS-server` (`192.168.56.10`) i `BUS-client` (`192.168.56.20`), połączone siecią host-only `192.168.56.0/24` przez drugą kartę (`enp0s8`) ze stałymi adresami. W pomiarach każda VM miała 2 procesory i około 4 GB pamięci. Pierwsza karta (mostkowana, `enp0s3`) niesie SSH i dostęp do internetu, potrzebny tylko przy instalacji (`apt`, `pip`). Konfigurację sieci opisuje [deploy/virtualbox.md](deploy/virtualbox.md).

## Instalacja

Szczegóły i oczekiwane wyniki każdego kroku: [deploy/server.md](deploy/server.md) (serwer), [deploy/klient.md](deploy/klient.md) (klient, po polsku), [deploy/virtualbox.md](deploy/virtualbox.md) (sieć między maszynami).

**1. Środowisko deweloperskie** (VM serwera, w katalogu repozytorium; Debian blokuje `pip` w systemie, więc w środowisku wirtualnym):

```
python3 -m venv .venv
.venv/bin/pip install -e '.[dev]'
```

**2. PKI.** Katalog `pki/` nie trafia do git. Skrypt pyta dwa razy o hasło klucza Root CA (`--root-pass-file FILE` pomija pytanie), buduje oba CA, certyfikat serwera, `client1`, `client2`, CRL i zestaw negatywny, po czym wszystko weryfikuje przez `openssl verify -x509_strict`:

```
scripts/pki/create.sh pki
scripts/pki/issue.sh pki bus-client       # kolejny klient, np. certyfikat maszyny klienckiej
scripts/pki/check.sh pki                  # ponowna kontrola całego PKI
```

**3. Serwer** (VM serwera). Skrypt najpierw sprawdza, a dopiero potem zmienia system; można go uruchamiać wielokrotnie. Instaluje konto `busvpn`, `/opt/busvpn`, `/etc/busvpn` i dwie jednostki systemd, niczego nie uruchamia i nie włącza przy starcie. Cofnięcie jest jednym poleceniem, bezpiecznym przy powtórzeniu:

```
sudo -n deploy/deploy-server.sh
sudo -n deploy/undeploy-server.sh
```

**4. Klient** (VM klienta). Na serwerze powstaje paczka z certyfikatem roota, certyfikatem i kluczem klienta, kodem i `python-pytun`; bez kluczy CA. Paczka (zawiera klucz prywatny) wędruje przez `scp`, a jej sumę `sha256sum` porównuje się z wypisaną na serwerze przed rozpakowaniem:

```
deploy/client-bundle.sh bus-client                 # na serwerze, jako zwykły użytkownik
scp UŻYTKOWNIK@192.168.56.10:busvpn-bundles/busvpn-client-bus-client.tar .    # na kliencie
sha256sum busvpn-client-bus-client.tar
tar -xf busvpn-client-bus-client.tar && cd busvpn-client-bus-client
sudo ./install-client.sh                           # opcja --wireshark dodaje Wireshark z GUI
sudo /opt/busvpn/uninstall-client.sh               # cofnięcie
```

Instalacja klienta nie tworzy usługi ani autostartu i nie zmienia sieci maszyny. Po instalacji paczkę z kluczem trzeba usunąć z obu maszyn.

**5. Konfiguracja.** Przykłady: [config/server.example.toml](config/server.example.toml), [config/client.example.toml](config/client.example.toml) (każdy klucz opisany w komentarzu). Pliki użyte na maszynach demonstracyjnych: [deploy/server.toml](deploy/server.toml), [deploy/client.toml](deploy/client.toml).

## Uruchomienie

**Serwer** (VM serwera). Uruchomienie `busvpn-server.service` startuje najpierw `busvpn-lan.service` (przestrzeń nazw z siecią prywatną i stroną WWW na `10.10.20.2`), potem zaporę i program. Jednostki nie mają sekcji `[Install]`, więc nic nie startuje samo.

```
sudo systemctl start busvpn-server.service
sudo journalctl -u busvpn-server.service -f
sudo deploy/server-net.sh status                   # tablica nftables, ip_forward, liczniki
sudo systemctl stop busvpn-server.service busvpn-lan.service
deploy/publish-crl.sh NAZWA_KLIENTA                # unieważnienie: nowa CRL i restart usługi
```

**Klient** (VM klienta, jako root):

```
sudo /opt/busvpn/venv/bin/busvpn client --config /etc/busvpn/client.toml
```

| Opcja | Znaczenie |
| :- | :- |
| `-v`, `--verbose` | przed nazwą polecenia (`busvpn -v client ...`): loguje każdy odrzucony pakiet i każdą kontrolę tras |
| `--config FILE` | plik TOML (wymagana, także dla serwera: `busvpn server --config FILE`) |
| `--cert FILE`, `--key FILE` | łańcuch certyfikatu i klucz prywatny; zastępują `cert` i `key` z pliku |
| `--keylog FILE` | zapis kluczy sesji TLS dla Wiresharka; tylko laboratorium, z ostrzeżeniem w logu |

Kody wyjścia klienta (`busvpn client --help` wypisuje je wszystkie):

| Kod | Znaczenie |
| :- | :- |
| 0 | zatrzymany przez Ctrl+C lub SIGTERM |
| 1 | inna awaria: np. nie można otworzyć TUN, albo trasa lub reguła maszyny omija VPN (także w trakcie pracy) |
| 2 | zły plik konfiguracji, certyfikatu lub klucza albo złe hasło |
| 3 | pierwsza próba połączenia nie powiodła się, a serwer nie powiedział „nie": brak połączenia, brak odpowiedzi w czasie, utrata połączenia, błąd lub alert TLS w handshake (każdy w sieci może je podrobić), odrzucenie certyfikatu serwera przez klienta, zamykanie serwera |
| 4 | prawdziwy serwer powiedział „nie" po handshake: odrzucił certyfikat, jest zajęty (tylko przy pierwszej próbie), zastąpił połączenie nowszym, zgłosił błąd protokołu albo oferuje inny tunel |

Pliki TOML: ścieżki względne liczą się od katalogu pliku; nieznany, brakujący lub błędny klucz zatrzymuje program z komunikatem, który nazywa plik i klucz.

| Plik | Klucze (domyślne w nawiasie) |
| :- | :- |
| serwer | `listen`, `port` (8443), `tun` (`tun0`), `server_address` (z prefiksem, np. `10.10.10.1/24`), `client_address`, `mtu` (1400), `lan`, `ca`, `cert`, `key`, `crl` |
| klient | `server` (adres IPv4), `port` (8443), `server_name`, `tun` (`tun0`), `tunnel`, `lan`, `ca`, `cert` i `key` (opcjonalne, gdy podano `--cert` i `--key`) |

**Wyjście.** Program loguje na standardowe wyjście błędów. Wycinek z jednego przebiegu na dwóch VM (`evidence/2026-12-22-t24-cable-cut/raw/client-terminal1.txt`): start pierwszej sesji i zakończenie drugiej (linie pośrednie pominięto):

```
2026-12-22 12:01:03,244 INFO opened TUN device tun0 with 10.10.10.2/24, MTU 1400
2026-12-22 12:01:03,255 INFO route added: 10.10.20.0/24 dev tun0
2026-12-22 12:01:03,264 INFO watching the routes of 10.10.10.0/24, 10.10.20.0/24: one that leads around tun0 ends the client
2026-12-22 12:01:03,264 INFO connected to 192.168.56.10:8443 (certificate for 'vpn.bus.lab' verified, TLSv1.3 TLS_AES_256_GCM_SHA384) as 10.10.10.2, tunnel 10.10.10.0/24, server 10.10.10.1, MTU 1400, networks behind it: 10.10.20.0/24
...
2026-12-22 12:04:20,153 INFO session ended: to server: 44 packets, 3696 bytes, dropped: none; from server: 44 packets, 3696 bytes, dropped: none; lasted 44 s
2026-12-22 12:04:20,175 INFO closed TUN device tun0
2026-12-22 12:04:20,176 INFO stopped on request
2026-12-22 12:04:20,176 INFO The VPN has stopped: traffic for 10.10.10.0/24, 10.10.20.0/24 is not protected now
```

Po stronie serwera (`journalctl`) pojawia się `session started: 'bus-client' from 192.168.56.20:..., address 10.10.10.2, TLSv1.3 TLS_AES_256_GCM_SHA384` (`evidence/2026-12-22-t24-cable-cut/raw/server-journal.txt`). W liczniku `dropped` każdy odrzucony pakiet ma nazwany powód: `not IPv4`, `malformed`, `IP options`, `too large`, `bad source`, `bad destination`, `refused by the kernel`. Skrypt pokazu na żywo, krok po kroku, jest w [docs/presentation/demo.md](docs/presentation/demo.md).

## Testy

**Testy jednostkowe** (`tests/unit/`, bez roota): ramki (podział strumienia w każdym bajcie, złe długości), reguły pakietów (podrobione źródło, IPv6, opcje IP), sesja i czas, TLS na parze gniazd (każdy element zestawu negatywnego, brak i wygasła CRL, klucz z trybem 0644, zła nazwa serwera), pętle serwera i klienta na atrapach TUN, trasy na atrapie `ip`, konfiguracja i polecenie. Testy własności (`hypothesis`) wysyłają po zalogowaniu dowolne strumienie ramek i bajtów i sprawdzają, że na urządzenie trafia tylko to, co reguły przepuszczają, a serwer się nie zatrzymuje.

**Testy laboratoryjne** (`tests/integration/`, marker `netns`): prawdziwe programy w czterech przestrzeniach nazw (`vl-client`, `vl-wan`, `vl-server`, `vl-lan`), zbudowanych przez `lab/netns-lab.sh`; dla każdego testu powstaje nowe laboratorium. Obejmują dostęp i odmowy certyfikatów, CRL, szyfrowanie na łączu, obejścia tunelu, przerwy łącza i powrót, kontrolę tras, zalew połączeń, zachowanie wobec wrogiego partnera, zaporę i obciążenie. Marker dostają wszystkie testy z `tests/integration/`. Gdy `sudo -n` nie działa, testy są pomijane z podanym powodem, a jedno uruchomienie naraz trzyma blokadę `lab/.lock`.

```
.venv/bin/pytest -q -m "not netns"         # tylko jednostkowe, bez roota
.venv/bin/pytest -q -m netns               # tylko laboratorium (sudo -n wywołują same testy)
.venv/bin/pytest -q                        # wszystko
```

Pytest uruchamia się jako zwykły użytkownik, nie przez `sudo`, i na pierwszym planie (proces w tle ma zignorowany SIGINT, co psuje testy sygnałów; opis w `evidence/2026-12-20-access-tests/README.md`). Laboratorium można zbudować ręcznie: `sudo -n lab/netns-lab.sh up`, potem `check`, `status`, `exec client|wan|server|lan POLECENIE` i `down`. Test reguły zapory F30 uruchamia się bez roota w odrębnej przestrzeni użytkownika: `lab/f30-vpn-port-test.sh` (zapis wyniku: `lab/f30-vpn-port-test.out`).

**Analiza statyczna** (konfiguracja w `pyproject.toml`; mypy w trybie `strict`):

```
.venv/bin/ruff check src tests
.venv/bin/ruff format --check .
.venv/bin/mypy src
```

Każda własność bezpieczeństwa ma test negatywny, który sprawdza powód odmowy, a testy mogą zawieść: skrypty `breakages.py` w katalogach dowodów wprowadzają celowe uszkodzenia produktu w kopii i pokazują, które testy wtedy czerwienieją.

## Dowody (evidence/)

Każdy katalog ma `README.md` z poleceniami, surowymi wynikami w `runs/` lub `raw/`, opisem tego, czego nie sprawdzono, i etykietą środowiska. Dwa środowiska nie są porównywane: „laboratorium" to przestrzenie nazw na jednej VM (jedno jądro, łącza veth, obie strony dzielą procesory), „dwie VM" to dwie maszyny VirtualBox na jednym laptopie w sieci host-only, która nie jest siecią fizyczną. Liczby z laboratorium nie są liczbami sieciowymi. Część `tNN` w nazwie katalogu to numer kroku pracy (np. `t19`), litera (`t17a`, `t17b`) oznacza jego część, a `d36` to numer decyzji D36 w [docs/DECISIONS.md](docs/DECISIONS.md); numery nie są numerami wymagań R1 do R11.

| Katalog | Co pokazuje | Gdzie | Główny wynik |
| :- | :- | :- | :- |
| `2026-12-20-access-tests` | testy odmowy i dostępu (zestaw negatywny, CRL, nazwa serwera, reguły pakietów, zapora) i dowód, że mogą zawieść | laboratorium | `pytest -m netns`: 42 passed trzy razy z rzędu (184, 185 i 181 s); 16 celowych uszkodzeń produktu w kopiach, każde powoduje błąd testów |
| `2026-12-20-t17a-robustness-tests` | przerwa łącza, restart serwera, unieważnienie w czasie przerwy, zajęte miejsce, kontrola tras | laboratorium | po odcięciu WAN serwer kończy sesję po 15,0 s ciszy (cztery przebiegi, jeden 15,1 s), klient po 15,0 s (pięć przebiegów); klient wraca 1,9 s po naprawie; 9 uszkodzeń |
| `2026-12-21-t17b-property-and-lab-tests` | wrogie strumienie po zalogowaniu (testy własności), zalew połączeń przy wolnym łączu, kolejność reguł i przekazywania w `server-net.sh` | laboratorium | cały zestaw: 1038 passed (975 jednostkowych i 63 integracyjne, 392,9 s); w zalewie ok. 140 połączeń/s z jednego adresu klient na łączu ok. 80 ms zalogował się 3 razy z 3 w każdym z 5 przebiegów (15 z 15); 12 uszkodzeń |
| `2026-12-21-t19-captures` | co widać w przechwyceniu: handshake, szyfrowanie ruchu do sieci VPN, certyfikaty z kluczami sesji, odwołany klient | laboratorium | 21 z 21 kontroli w każdym z dziewięciu zimnych startów (14 s każdy); grupa 4588 = `X25519MLKEM768`, szyfr `TLS_AES_256_GCM_SHA384`; `ping` ze znacznikiem: 20 ramek na `tun0`, 0 na łączu zewnętrznym; nazwa serwera jawna (SNI) |
| `2026-12-21-t20-performance` | przepustowość, opóźnienie, czas nawiązania, CPU i strata pakietów, z tunelem i bez | laboratorium | 12 z 12 kontroli PASS (2468 s). Mediana z 5 przebiegów `iperf3 -t 10`: tunel 563,5 Mbit/s (klient wysyła) i 624,8 (w drugą stronę), bez tunelu ok. 38 839 i 39 382 Mbit/s (jądro, łącza veth). Przy 1 % strat 5,5 Mbit/s w tunelu wobec 5,9 bez, ale średni czas odpowiedzi wewnątrz tunelu 1072 ms wobec 22 ms |
| `2026-12-21-d36-queues` | eksperyment: czy krótsza kolejka `tun0` (`txqueuelen`) i `TCP_NOTSENT_LOWAT` skracają opóźnienie pod stratami | laboratorium | 19 z 19 kontroli PASS (2780 s). Kolejka 64 skraca średni czas odpowiedzi wewnątrz tunelu przy 1 % strat z 1053 do 479 ms, ale przepustowość bez strat (10 ms w każdą stronę) spada z 316 do 19 Mbit/s; kod bez zmian |
| `2026-12-21-t23-two-machines` | te same kontrole i pomiary między dwiema maszynami, skrypty klienta i serwera | dwie VM | przebieg 2 (czysty): klient 30 z 30, serwer 13 z 13, kontrola krzyżowa 11 z 11. Mediana z 5 przebiegów: tunel 569,1 Mbit/s i 482,0, bez tunelu 4629,8 i 4416,9 (tunel to 10,9 do 12,3 % przepustowości bez tunelu); ping bez obciążenia 1,520 ms w tunelu wobec 0,526 ms bez. W przebiegu 1 jedna kontrola serwera (SV6) nie przeszła przez błąd procedury (`scp` w trakcie), nie przez wyciek |
| `2026-12-22-t24-cable-cut` | odcięcie kabla host-only klienta w VirtualBox, jeden przebieg | dwie VM | obie strony kończą sesję po 15 s ciszy; klient zachowuje `tun0` i trasy, ponawia próby (cztery `timed out`, po 10 s każda) i wraca po `connected again after 71 s` liczonych od `connection lost`; 83 pingi bez odpowiedzi (14 trafiło do martwego połączenia, 69 czekało w kolejce `tun0`). To jedna obserwacja bez mediany; nie było przechwytywania, więc brak wycieku podczas przerwy nie jest tu pokazany |

## Struktura repozytorium

| Ścieżka | Zawartość |
| :- | :- |
| `src/busvpn/` | kod produktu (moduły: sekcja Architektura) |
| `tests/unit/`, `tests/integration/` | testy bez roota i testy w laboratorium przestrzeni nazw (`netns`); `tests/conftest.py` buduje tymczasowe PKI prawdziwym `scripts/pki/create.sh` |
| `config/` | przykładowe pliki TOML serwera i klienta |
| `scripts/pki/` | `create.sh`, `issue.sh`, `revoke.sh`, `refresh-crl.sh`, `check.sh` oraz wspólne `common.sh` |
| `deploy/` | wdrożenie serwera (`deploy-server.sh`, `undeploy-server.sh`, `server-net.sh`, `busvpn-lan.sh`, `publish-crl.sh`), jednostki w `systemd/`, paczki i instalacja klienta (`client-bundle.sh`, `install-client.sh`, `uninstall-client.sh`, `demo-bundle.sh`, `install-demo.sh`), pliki `server.toml` i `client.toml`, opisy `server.md`, `klient.md`, `virtualbox.md` |
| `lab/` | `netns-lab.sh` (laboratorium w przestrzeniach nazw), `f30-vpn-port-test.sh` i jego wynik |
| `evidence/` | dowody: polecenia, surowe wyniki, skrypty pomiarowe i opisy |
| `docs/` | wymagania, decyzje, kłopoty, skrypt pokazu, źródło specyfikacji |
| `pki/` | wygenerowane certyfikaty i klucze; poza git |
| `pyproject.toml` | metadane pakietu, polecenie `busvpn`, ustawienia `ruff`, `mypy` i `pytest` |

## Ograniczenia

- Brak kill switcha: po zakończeniu klienta ruch do `10.10.10.0/24` i `10.10.20.0/24` idzie jawnie trasą domyślną (F1). Podczas utraty połączenia klient zachowuje `tun0` i trasy, więc wtedy ruch prywatny nie wycieka; sam program wypisuje to zdanie przy każdym zakończeniu.
- Nazwa serwera (`vpn.bus.lab`) jest jawna w ClientHello (SNI), bo nie używamy Encrypted Client Hello. Obserwator widzi, z jakim serwerem klient się łączy, ale nie widzi certyfikatu klienta ani zawartości (`evidence/2026-12-21-t19-captures/`, V1.5).
- Jeden klient naraz (D03); tylko IPv4 (D29), a kontrola tras nie obejmuje IPv6.
- TCP w TCP: pod stratami średnia przepustowość tunelu jest taka jak bez tunelu, ale opóźnienie wewnątrz tunelu rośnie do ok. 1 s i zdarzają się sekundy bez danych (`evidence/2026-12-21-t20-performance/`). Eksperyment D36 nie dał konfiguracji, która poprawia to bez utraty przepustowości; kolejki ograniczonej czasem (AQM) nie sprawdzono.
- Wydajność zmierzono w laboratorium i na dwóch VM na jednym laptopie, które dzielą procesory; to nie jest sieć fizyczna. Co ogranicza przepustowość, nie zbadano: w laboratorium żaden program nie wykorzystuje całego rdzenia, a w pomiarze na dwóch VM bardziej obciążony program pracuje na 94,5 do 99,6 % rdzenia, co tego nie dowodzi.
- Unieważnienie i wygaśnięcie certyfikatu działają przy następnym połączeniu (F3, F15); `deploy/publish-crl.sh` restartuje usługę, co kończy otwartą sesję. Klient nie sprawdza CRL dla certyfikatu serwera.
- CRL pośredniego CA wygasa po 30 dniach od ostatniego wydania (F36), a wygasła CRL odrzuca wszystkich klientów; odnawia ją `scripts/pki/refresh-crl.sh` (potrzebne hasło Root CA).
- Klucze CA leżą na tej samej maszynie co serwer, a SSH przyjmuje hasło (F29); w prawdziwym wdrożeniu CA jest offline.
- Zapora serwera nie współistnieje z innymi tablicami używającymi śledzenia połączeń (`up` kończy się kodem 78), a `systemctl reload nftables` lub ręczne `nft flush ruleset` usuwa tablicę, gdy przekazywanie pozostaje włączone (F34).
- Serwer przetwarza wszystko w jednym wątku; zalew od posiadacza ważnego certyfikatu lub wielu napastników obniża przepustowość (F6, F8, F9).
- Tylko Linux; jednostki systemd nie startują przy uruchomieniu systemu.

## Dokumentacja

- [docs/REQUIREMENTS.md](docs/REQUIREMENTS.md): wymagania R1 do R11, ocenianie, luki i sprzeczności fazy 1 (G1 do G8).
- [docs/DECISIONS.md](docs/DECISIONS.md): decyzje D01 do D39, zakres, przyjęte uwagi z przeglądów (F1 do F40).
- [docs/DIFFICULTIES.md](docs/DIFFICULTIES.md): napotkane problemy i ich rozwiązania.
- [docs/presentation/demo.md](docs/presentation/demo.md): skrypt pokazu na żywo (10 minut) z poleceniami, oczekiwanymi ekranami i planem awaryjnym.
- [docs/spec/](docs/spec/): źródło specyfikacji w LaTeX (`main-bus.tex`; w repozytorium stan z fazy 1).
- [docs/phase1/](docs/phase1/): materiały z fazy 1 (opis tematów, szkic specyfikacji, prezentacja 1); pliki PDF są własnością kursu i nie są publikowane w repozytorium.
- [deploy/server.md](deploy/server.md), [deploy/klient.md](deploy/klient.md), [deploy/virtualbox.md](deploy/virtualbox.md): wdrożenie serwera, instalacja klienta, sieć między maszynami.
