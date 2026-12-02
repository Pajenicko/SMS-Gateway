# SMS brána na HW expLORA Gateway Pro – návrh (stav 1.0.0)

> Tento dokument je v češtině a je referencí návrhu pro přispěvatele.
> Uživatelská dokumentace je v `docs/html/index.html` (CZ/EN) a `docs/api.md`.
>
> This document is the design reference for contributors (Czech).
> User documentation: `docs/html/index.html` (CZ/EN) and `docs/api.md`.

Cíl: firemní SMS brána (A7682E + Ethernet) – příjem SMS s trvalým uložením,
odesílání, log odeslaných a hlavně stabilní API pro napojení podnikových systémů.
Produktem je API; web UI je jen pro správu.

Pozn.: značky M0–M7 v textu označují vývojovou etapu, ve které bylo tvrzení
změřeno nebo rozhodnuto; (M0) = ověřeno měřením modemu A7682E. Co je ověřeno
ve verzi 1.0.0: `docs/testing.md`.

## 1. Rozsah v1 a ne-cíle
V1:
- příjem SMS (vícedílné, GSM-7/UCS-2, binární) s trvalým uložením;
- odesílání (fronta, stav po částech, doručenky, TTL, priorita);
- log odeslaných;
- REST API + 1 webhook;
- minimální admin UI.

Ne-cíle a limity, které se zdokumentují:
- LoRa (rádio se jen uspí), MQTT, LTE data jako uplink, více SIM, hovory, USSD;
- alfanumerický odesílatel nejde (SIM odesílá z čísla);
- opt-out / STOP řeší integrátor;
- propustnost ~1 SMS (část) za ~1 s (změřeno v M0), plus fair-use limity operátora na SIM;
- doručení příchozích i webhooků je at-least-once, pořadí není zaručeno;
- `sent` bez `delivered` je normální konečný stav (operátor report nemusí poslat).

## 2. Architektura
- Nový repozitář, GPL-3.0-or-later (odvozeno z expLORA), PlatformIO `esp32dev`,
  stejné piny, `pro_16MB.csv`, stejný toolchain a pinované knihovny.
- Převzato:
  - `variants/pro`, `Uplink` (Ethernet primárně);
  - `WebAuth` + hardening patch (upravený, viz 6.4);
  - `ConfigManager`, `Logging/LogRing`, `HeapGuard`, `Liveness`, `WatchdogPause`,
    `PowerSource`;
  - `GatewayOta` + `SigVerify` s **vlastním novým klíčem**;
  - SIM-PIN logika z `LteModem` (PIN jen jednou, odmítnutý v NVS).
- Vypuštěno: Protocol, SensorManager, MQTT, manifest/auto-update expLORA,
  ReleaseKeys, PPP/CMUX.
- WiFi: vypnutá ve výchozím stavu (vrací ~21 kB RAM). Access point (M1),
  adresa 10.217.88.1/24 (neobvyklá podsíť, nekoliduje s běžnými LAN):
  - bez hesla admina (nové zařízení): otevřený AP pro první nastavení, jen když
    není link Ethernetu ani připojená WiFi stanice; AP, který běží ve chvíli
    nastavení hesla, běží dál do objevení linku (admin přes něj nastavuje síť);
  - s heslem: nikdy AP při výpadku linku. Volitelně (nastavení „Recovery AP po
    startu“, **výchozí vypnuto**) WPA2 recovery AP 5 min po každém startu bez
    ohledu na link, déle jen dokud je připojený klient, nejvýš 30 min od startu.
    Heslo WiFi je náhodné (16 znaků bez zaměnitelných, HW RNG), vznikne na
    zařízení, je v NVS a zobrazí se jen přihlášenému adminovi na stránce System
    (tlačítko „nové heslo“). S heslem admina nesouvisí;
  - bez recovery AP se špatná statická IP / VLAN opraví přes sériovou konzoli
    (`reset-network`);
  - API se klientům AP vždy odmítá (403; lokální adresa AP nebo adresa klienta
    z podsítě AP); captive DNS odpovídá jen klientům z podsítě AP.
- **Modem bez PPP**: čistý AT na UART2, žádné LTE data.
- Obnova Ethernetu (M7, `src/Network/EthRecovery.h`): LAN8720A po výpadku
  linku může hlásit navázaný link, kterým nic neprojde (vrací se mu jen
  vlastní rámce), a už se znovu nedohodne. Rozhoduje příjem od jiných
  stanic: link nahoře a ani jeden takový rámec 30 s (se signaturou
  fantomu: link do 5 s po výpadku nebo ozvěna vlastních rámců), jinak 65 s
  (víc než dvě periody LLDP / EAPOL); BPDU, EAPOL a LLDP bere MAC přes tři
  položky adresního filtru (žádný příjem všech multicastů). Se statickou
  adresou až po první odpovědi brány na ARP, jinak po 10 min úplného
  ticha. S DHCP rámce chodí, ale adresa ani po 3 min; nebo bez linku 30 s
  po ztraceném linku → reset PHY ve vlastní úloze (driver stop, nRST
  200 µs, 100 ms, start, při chybě ještě jednou). Prvních 10 resetů zhruba
  po 30 s, pak dvojnásobný interval až 10 min (statická adresa bez
  úspěchu hned 10 min); minuta v pořádku ukončí sérii. Deska bez kabelu se
  neresetuje; výpadek routeru nic nestojí, dokud v LAN někdo vysílá. Stav
  a čítače v `/diag/heap` (`eth`). Každá změna linku (up / down) má svůj
  řádek v logu, i v dlouhé sérii resetů; jen kmitající link je omezen
  (`src/Network/LinkLog.h`): vlastní řádek, dokud v předchozí minutě
  (klouzavé okno) nebylo 5 změn, tedy nejvýš 5 vlastních řádků za
  libovolnou minutu; pak se počítá a jednou za minutu jde souhrnný řádek
  s počtem (i ustálené kmitání po 10 s). Kmitání skončí, jakmile je
  četnost zpět pod limitem a souhrn je venku (další změna má zase vlastní
  řádek), nebo minutou bez změny. Resety PHY (2 změny na reset, nejméně
  30 s od sebe) zůstávají normálně pod limitem, ale jen s rezervou doby
  down → up jednoho resetu (~2 s); šestá změna v minutě a ty do jejího
  souhrnu se sečtou. Na záznamu skutečného selhání linku (32 změn) má vlastní
  řádek 28, sečtou se 4 z úvodního shluku (nativní `test_link_log`).

Úlohy FreeRTOS:
- `ModemTask` (core 1) – jediný vlastník UART2. Pevné buffery bez `String +=`,
  parser řádků a URC, stavový automat.
  - M2: UART přes ovladač ESP-IDF (ne `HardwareSerial`): události přetečení
    FIFO / plného bufferu čte přímo ModemTask z fronty ovladače, takže ví,
    kterého příkazu se týkají, a nepotřebuje task událostí, který vytváří
    `onReceiveError()` (~2.4 kB RAM). RX ring 2 kB (změřeno max 191 B), práh
    přerušení FIFO 32 B místo 120 B.
- `StoreTask` (stack 8 kB) – jediný zapisovatel zpráv do LittleFS (aktivní data,
  archiv, indexy). V něm se také parsuje JSON těla API (ne na stacku AsyncTCP).
- `WebhookTask` – HTTP/TLS klient s vlastním stackem 10 kB. Neblokuje storage
  ani `loop()`.
- `loop()` – údržba, OTA validace, HeapGuard.

**Odložená odpověď API (AsyncTCP se nikdy neblokuje):**
- Handler zkopíruje tělo do jobu z pevného poolu (2 joby × 4 kB, fallback 1 z §7). Request se
  zapauzuje (`request->pause()` → `weak_ptr`). Když je pool plný → hned 503 +
  `Retry-After: 1`.
- Job má atomický stav `PENDING → WRITING → DONE`, nebo `PENDING → CANCELLED`
  (CAS):
  - StoreTask job převezme jen přes CAS `PENDING→WRITING`;
  - timeout handleru (5 s) odpoví 503 **jen když vyhraje** CAS
    `PENDING→CANCELLED`, takže nic nebylo zapsáno;
  - jakmile je job ve `WRITING`, už se nezruší. Zápis je bod bez návratu
    a omezený časem (viz zámek níže).
- Vlákna:
  - **odpověď posílá `loop()`**, ne StoreTask. Je to vzor z příkladu knihovny pro
    pozastavené requesty;
  - `loop()` každých ~10 ms projde joby: `DONE` → `weak_ptr.lock()` → `send()`;
    `PENDING` po deadlinu 5 s → CAS na `CANCELLED` → 503;
  - když `lock()` selže (klient odešel, patch request uvolnil), zpráva zůstává
    uložená a job se hned uvolní;
  - slot jobu se uvolní po odeslání odpovědi nebo po neúspěšném `lock()`.
- Stejnou cestou jdou všechny zápisy z API (`POST /sms`, cancel, `inbox/ack`,
  správa klíčů) i čtení z flash (viz níže).
- Fronta StoreTask má dvě priority. Požadavky z modemu (uložení příchozí, stav
  části) mají přednost před joby API, takže burst API nezdrží `CMGD`.
- Čtení API (list, lookup, status s úložištěm) provádí StoreTask:
  - čtecí joby mají vlastní pool (4 × ~64 B, bez bufferu těla) a nezabírají
    zápisové joby;
  - StoreTask vyrenderuje stránku JSON do sdíleného render bufferu (8 kB). Když se
    další záznam nevejde, stránka skončí s `has_more` + kurzorem;
  - pak se stránka **zkopíruje do vlastní alokace odpovědi**. Alokace jde přes
    `HeapGuard::admit` (špička ≈ velikost stránky + 8 kB); bez admit → 503 +
    `Retry-After`. Render buffer se **hned uvolní** pro další job;
  - `loop()` odešle odpověď, která tu kopii vlastní a uvolní ji při dokončení
    nebo odpojení. Nikdy se neposílá ukazatel do sdíleného bufferu;
  - největší jednotlivý záznam se do stránky vejde vždy, takže stránkování vždy
    postoupí:
    - max ~7.5 kB: 670 UCS-2 řídicích znaků po 6 B escape;
    - hex TPDU se v listech nevrací, jen v `GET /inbox/{id}?raw=1`, a to bez textu;
- AsyncTCP task nikdy nesahá na LittleFS ani na permit.
- Ukládání konfigurace z web UI jde také přes `loop()`, ne z async tasku.
- Stres test v M1/M4:
  - odpojení klienta ve `WRITING`;
  - low-heap drop;
  - 30 s lifetime;
  - souběh čtení s eviction;
  - dva klíče čtou současně a jeden klient je pomalý / throttlovaný (žádné
    míchání dat, žádné blokování ostatních).
- Job vlastní kopii těla, takže uvolnění requestu patchem nevadí.

**Zámek flash/UART** – převezme se `FlashPermit` z reference a rozšíří se:
- UART má jen TX/RX bez flow control. Mazání sektoru (≥40 ms) přeteče 128 B FIFO
  (~11 ms při 115200) – riziko jen u **dlouhých odpovědí**.
- ModemTask drží permit jen kolem příkazů s odpovědí > ~100 B (`CMGR`, `CMGL`,
  `CPMS?`, `COPS?`, `CSCA?`, `ATI`). **Nikdy** ho nedrží při čekání na `CMGS`,
  u `AT` / `CSQ` ani při čekání na potvrzení od StoreTask (žádný deadlock).
- Permit berou **všichni** zapisovatelé flash:
  - StoreTask (jedna dávka záznamů na jedno převzetí, max ~150 ms; úklid po malých
    krocích);
  - `ConfigManager`, zápisy NVS (PIN flag), `WebAuth` (heslo – v referenci permit
    nebere, doplní se), soubor klíčů, čítače nákladů.
- OTA: zápis trvá minuty, proto **režim quiesce** (končí s OTA, nebo po receive
  timeoutu uploadu, pokud se upload zasekne):
  - modem nepouští nové `CMGS` ani skeny, příchozí zůstávají v modemu;
  - `POST /sms` vrací 503 `maintenance`;
  - po OTA (nebo zrušení) se pokračuje drainem.
- Po každém uvolnění permitu zapisovatelem ModemTask resynchronizuje parser
  (drain RX, zahodí rozdělaný řádek, zkontroluje overflow flag).
- Krátké URC (`+CMTI`, `+CDSI` ~20–30 B) se vejdou do FIFO i během zápisu. URC
  jsou přesto jen „nápověda“ a pravdou je periodický sken úložiště modemu.
- Každé PDU se validuje (hex, deklarovaná délka) a při chybě se čte znovu.
- Čítač přetečení UART je v `/diag`.

## 3. Modem a SMS

### 3.1 Init po každém startu modemu (i po neočekávaném rebootu, poznaném z boot URC)
1. `ATE0`, `AT+CMEE=1` (číselné kódy chyb). M2: modem si CMEE při vlastním
   startu (kolem `SMS DONE`) vrátí na 2, proto se `CMEE=1` posílá znovu po
   `SMS DONE`, ověří se `AT+CMEE?` a zdravotní sonda každých 30 s je
   `AT+CMEE=1` (s CMEE 2 přijde `+CMS ERROR: <text>` bez kódu → `unknown`).
2. SIM/PIN (převzatá logika).
3. Čekat na `SMS DONE` (M0: ~7 s po zapnutí), max 30 s. Boot URC: `*ATREADY: 1`, `+CPIN: READY`, `SMS DONE`.
4. `AT+CMGF=0`.
5. `AT+CSMS=0`, aby nebylo potřeba `+CNMA`.
6. `AT+CPMS` (viz 3.3).
7. `AT+CNMI=2,1,0,2,0` – mt=1 → `+CMTI`, ds=2 → doručenky se ukládají do ME
   (`+CDSI: "ME",<idx>`, ověřeno v M0). Samostatné SR úložiště není, doručenky
   jsou v ME spolu se zprávami (rozliší se podle MTI).
8. `AT+CSCA?` musí být neprázdné, jinak alarm. V PDU se dává SCA `00`.
9. `AT+CTZU=1`.
10. Plný drain (`CMGL=4` přes všechna úložiště) **před** přijetím odesílání.
- APN zůstává v konfiguraci: LTE attach potřebuje default bearer i bez dat (M2M SIM).
- Registrace: odesílat se smí, když je `+CEREG` nebo `+CREG` 1/5 (M0: obojí 1 na
  LTE, SMS přes IMS).
- `AT+CNUM` a příkazy nad telefonním seznamem SIM se nepoužívají (M0: blokují
  UART ~60 s).
- Health: `AT` každých 30 s. Po 3 selháních power-cycle: `AT+CPOF`, čekat na
  `POWERD DOWN` (M0: ~2.5 s, strop 5 s), GPIO2
  LOW, piny 5/17 jako INPUT, **napájení vypnuté 20 s** (M0: zapnutí do ~8 s od
  GPIO2 LOW modem nenaběhne), pak backoff.
  - Nikdy uprostřed `CMGS`; rozpracovaná část se nejdřív označí `unknown`.
- Plánované restarty (OTA, změna konfigurace, HeapGuard) nejdřív zapnou quiesce
  (žádné nové části) a pak čekají na rozpracovanou operaci, max timeout `CMGS`.
- Tolerance cizích URC: `RING`/`+CLIP` → `AT+CHUP` a zalogovat maskované číslo,
  neznámé URC ignorovat.

### 3.2 PDU kodek (čistý C++, nativní testy + fuzz)
Příjem:
- GSM-7 vč. extension tabulky a UDH septet paddingu;
- národní shift tabulky (aspoň neporušit, uložit raw);
- UCS-2;
- 8bit/binární → `encoding:"binary"`, hex `data`;
- concat 8bit (IEI 00) i 16bit (IEI 08);
- alfanumerický odesílatel (TOA D0);
- třídy 0/2, message-waiting DCS;
- STATUS-REPORT PDU nalezené v úložišti;
- `+CMT` (class 0 i při mt=1).
- Vždy se ukládá i surové TPDU (bez SMSC) – pro audit a deduplikaci.

Odesílání:
- přesná kontrola znakové sady; extension znaky = 2 septety;
- `encoding: auto|gsm7|ucs2`;
- délka max 10 částí, delší text se odmítne (422);
- TP-VP relativní z `validity` (výchozí 24 h, **max 72 h**);
- SRR podle `report`.

### 3.3 Úložiště v modemu
- `AT+CPMS="ME","ME","ME"` (M0: ME 180 míst, SM 15).
- Kombinované `CPMS` modem neumí (M0: `+CMS ERROR: 303`). Sken SIM proto
  přepne všechna tři úložiště na SM, přečte a uloží zprávy (`CMGL=4`), smaže je
  a vrátí `CPMS` na ME. Dělá se při startu a pak každých 10 min nebo po
  `+CMTI: "SM"`; ME se skenuje každých 60 s.
- `+SMS FULL` (M0: neověřeno, best-effort; pravdou je `CPMS?`) a plné úložiště
  z `CPMS?` → alarm, `/status`, webhook
  `storage.modem_full`.

### 3.4 Příjem (store-then-delete)
1. ModemTask přečte PDU (`CMGR`) a zvaliduje ho.
2. Pošle ho do `StoreTask`.
3. `StoreTask` ho trvale zapíše a pošle potvrzení.
4. Teprve pak ModemTask provede `AT+CMGD`.
- Jednodílná zpráva jde rovnou do archivu `in/` jako samostatný snapshot (viz 4.2).
- Část vícedílné zprávy jde jako samostatný soubor do `reasm/` (max 64). Skládá se podle
  (odesílatel, ref, šířka ref, celkem). Po kompletaci:
  1. zapíše se snapshot do `in/` se všemi TPDU (sync);
  2. teprve pak se smažou soubory částí.
  - Pád mezi kroky 1 a 2 se při bootu srovná podle hashů.
  - Timeout 1 h → snapshot `incomplete`. Pozdní části = další `incomplete`.
  - Plný `reasm/` (64) → nejstarší skupina se uzavře jako `incomplete`.
- Ukládají se jen surová TPDU (bez SMSC) + metadata. Text se dekóduje při čtení:
  záznam je soběstačný a archiv je menší.
- Deduplikace:
  - klíč je SHA-256 (8 B) celého TPDU;
  - okno je posledních 256 hashů z konce archivu + `reasm/` a přepočítá se
    při bootu.
- Chyba I/O úložiště (ne kvóta): nemazat z modemu, alarm `storage.error`, nic
  nezahodit. Kvóta řeší eviction (4.4).

### 3.5 Odesílání
Stav se vede **po částech**: state, MR, attempts, cms_error, sent_at.
- Odesílá se vždy jedna část naráz: nejvyšší priorita, pak nejstarší, **ze zpráv,
  které jsou připravené**. Část v retry backoffu neblokuje začátek fronty.
- Před `AT+CMGS` se trvale zapíše `sending` pro danou část.
- Výsledek:
  - `+CMGS: <mr>` **a finální `OK`** → `sent`, uloží se MR. M0: `+CMGS: <mr>`
    přichází i před `+CMS ERROR`, takže rozhoduje jen finální výsledek;
  - `+CMS ERROR`, který prokazuje neodeslání (tabulka kódů, např. 41, 42, 47,
    331 no network, 330 SMSC unknown, …) → retry jen té části se stejným concat
    ref, exp. backoff, max 5 pokusů. Kód 38 nejvýš 2 pokusy celkem (M0: vrací ho síť
    okamžitě i pro neplatné národní číslo);
  - trvalé chyby (např. 1, 21, 28, 29, 50, 96, 304, 305) → `failed`;
  - nejednoznačné (timeout, 332 network timeout, neznámý kód) → `unknown`,
    **nikdy automaticky znovu**. Tabulka kódů se doladí v M2 podle manuálu A76XX.
- Timeout `CMGS`: 120 s (M0: běžně 0.6–1.0 s). Při timeoutu
  ESC (0x1B, nikdy Ctrl-Z 0x1A, to by odeslalo; M0: ESC v promptu → `OK`),
  čekat, `AT`; když modem neodpovídá, power-cycle. Část je `unknown`.
- Dokud nepřišel prompt `> ` nebo finální výsledek, nic dalšího se modemu
  neposílá (M0: příkaz poslaný předčasně se stane obsahem PDU).
- Při nepřipojené síti fronta čeká; pokusy se nečerpají.
- TTL (`expires_at`, výchozí 1 h, max 72 h): neodeslané části po TTL → `expired`.
- **Selhání části zastaví zbytek:** když část skončí `failed`, `expired` nebo
  `unknown`, další neodeslané části té zprávy se neposílají (`skipped`) –
  neplatit za zprávu, kterou příjemce nesloží.
- Stav zprávy se počítá z částí; platí první řádek odshora, který sedí:

| Podmínka | Stav zprávy | Finální |
|---|---|---|
| zrušeno před odesláním čehokoli | `canceled` | ano |
| některá část `sending`, nebo některé `sent` a jiné ještě `queued`/v backoffu | `sending` | ne |
| nic neodesláno, žádná část `unknown`, čeká se | `queued` | ne |
| nic potvrzeně odesláno, některá část `unknown` | `unknown` | ano |
| nic potvrzeně odesláno, první část `failed` / `expired` | `failed` / `expired` | ano |
| některé `sent`, zbytek `failed`/`expired`/`unknown`/`skipped`/`canceled` | `partially_sent` | ano* |
| všechny `sent`, některý report 0x40–0x7F | `undelivered` | ano |
| všechny `sent` a všechny reporty 0x00–0x1F | `delivered` | ano |
| všechny `sent`, `report:false` | `sent` | ano |
| všechny `sent`, reporty chybí nebo 0x20–0x3F | `sent` | ne do `report_deadline` |

\* Reporty odeslaných částí se u `partially_sent` dál zaznamenávají po částech,
ale stav zprávy už se nemění.

- `report_deadline = sent_at + validity + 1 h` (validity ≤ 72 h). Po něm je `sent`
  finální.
- Doručenky:
  - tabulka čekajících reportů má 384 položek × 24 B (fallback z §7): MR, hash normalizovaného
    příjemce, id, část, sent_at a po archivaci **segment + pořadí v sidecaru**.
    Pozdní report tak zapíše přímo jednu položku sidecaru bez hledání. RAM je
    autoritativní, perzistence přes stavový log (4.1);
  - párování: MR + normalizovaný příjemce (TP-RA může přijít v národním formátu)
    + `sent_at ≤ čas reportu ≤ report_deadline`. Když sedí víc položek, rozhoduje
    TP-SCTS z reportu (čas přijetí v SMSC) porovnaný s vlastním `sent_at` brány
    (tolerance ±2 min), jinak nejnovější nespárovaná část. `+CMGS` vrací jen MR,
    jiný údaj o submitu brána nemá;
  - bez platných hodin brány se okno nekontroluje a bere se nejnovější
    nespárovaná;
  - plná tabulka → nejstarší položka se zahodí (zpráva zůstane finální `sent`,
    čítač `reports_dropped`).
- Restart ve stavu `sending` → ta část je `unknown`.

## 4. Úložiště (LittleFS ~7.9 MB)

Nepřipojený oddíl (prázdná nebo poškozená deska): brána běží bez úložiště,
nic se neformátuje samo. Nové zařízení (bez hesla admina) s nepřipojeným
oddílem dostane na stránce `/password` nejdřív formulář pro formátování a
`POST /system/format` projde bránou „nejdřív heslo“ (`WebForms::freshDeviceAllows`):
stav bez hesla už dovoluje každé session (přihlášení prázdným heslem) heslo
nastavit a pak formátovat, takže nové právo nevzniká. Formátování smaže
vše, co na oddílu je; připojení může selhat i přechodně, proto stránka
radí zařízení, které už data mělo, nejdřív jednou restartovat. Session i
form token se kontrolují jako u každého POST; formátování se odmítne,
když je oddíl připojený – při požadavku i znovu v jobu těsně před ním
(druhý POST ve frontě nic nesmaže). Heslo admina je v NVS (mimo LittleFS) a
uloží se i bez úložiště – výsledek to řekne a dodá, že nastavení, API klíče
a zprávy se do formátování uložit nedají (ty už chybu vracejí).

Rozdělení: **aktivní data** (malá, s pevnými sloty, přepis na místě) a **archiv**
(append-only, jen hotové soběstačné snapshoty + omezené události). V archivu není
nic „živého“, takže eviction nikdy nemusí nic přesouvat.

Pozn. k LittleFS: soubory jsou CTZ skip-listy. Zápis doprostřed souboru zkopíruje
vše od toho místa do konce. Proto **žádné přepisy na místě ve velkých souborech**:
- malé neměnné soubory;
- append-only logy s checkpointem;
- přepis na místě jen u souborů ≤ ~8 kB.
- V M1 se cena přepisu na místě změří pětiminutovým testem.

### 4.1 Aktivní data
- `ob/<id>` – jeden **neměnný** soubor na odchozí zprávu (max 150, fallback z §7). Zapíše se jednou
  při `POST` a smaže se po archivaci. Pořadí u `POST /sms`:
  1. zápis + sync `ob/<id>`;
  2. záznam `queued` do `state.log` + sync;
  3. teprve pak 202. Obsah:
  - zakódovaná uživatelská data po částech (max 10 × 140 B), encoding, concat ref,
    UDH – přesně ty bajty, které se při retry pošlou znovu;
  - parametry, `key_id`, `ref`, hash idempotence.
- `state.log` + `state.ckp` – stav v RAM je autoritativní a zahrnuje:
  - index `outbox` (stav částí, MR, attempts, cms_error, sent_at, priority, expiry);
  - tabulku reportů;
  - frontu webhooků.
  Perzistence:
  - každá změna se připíše jako ~16–24 B záznam (CRC, seq) na konec logu;
  - když log přeroste 32 kB, zapíše se celý stav do `state.ckp` (tmp + rename)
    a log se založí znovu;
  - boot = checkpoint + přehrání logu podle seq.
- `reasm/<hash>` – jeden malý soubor na přijatou část vícedílné zprávy (max 64).
- `acks` – bitmapa (4 kB), atomický přepis (tmp + rename) při `POST /inbox/ack`.
- `meta` – high-water mark id per proud, `instance_id`. Atomicky při rotaci
  segmentu.
- Webhook fronta (`whq`) drží jen reference (typ události + id + `event_id`).
  Payload se renderuje až při odeslání, takže zpráva vyřazená z archivu se pošle
  jen s metadaty.

### 4.2 Archiv (append-only segmenty)
- Proudy `in/` a `out/`, segmenty po 64 kB, binární záznamy (délka, CRC32, seq).
- `in/`:
  - snapshot přijaté zprávy (TPDU + metadata), zapsaný jednou;
  - id se přidělují při zápisu snapshotu, takže rostou monotónně → `GET /inbox/{id}`
    najde přesně jeden segment.
- `out/`:
  - snapshot odchozí zprávy ve chvíli, kdy opustí outbox (finální, nebo `sent`
    čekající na reporty);
  - **žádné roztroušené události**. Každý segment má sidecar `out/<seg>.st`, což je
    pevné pole indexované pořadím snapshotu v segmentu: id (4 B), stav reportu
    po částech (10 × 1 B), final flag (≤ ~430 položek × 16 B ≈ 7 kB);
  - pozdní report nebo finalizace přepíše na místě jednu položku sidecaru
    (malý soubor, levné). Sidecar se maže spolu se segmentem.
- V RAM je souhrn segmentu: min/max id snapshotů, 128 × 16 B.
- Lookup `GET /sms/{id}`:
  1. RAM index outboxu;
  2. jinak segmenty, jejichž min/max obsahuje id. U přesného určení se čtou jejich
     sidecary (obsahují id), pak jeden snapshot;
  - rozsahy se překrývají jen kvůli zprávám, které čekaly ve frontě. Hledání je
    vždy omezené počtem segmentů (~30) a vždy rozhodne;
  - nenalezeno → **404** (vyřazeno nebo neexistuje), nikdy 503.
- Pořadí zápisu (crash-safe):
  1. snapshot + položka sidecaru (sync);
  2. záznam `archived` do stavového logu;
  3. smazání `ob/<id>`.
  - Při bootu se duplicita srovná podle id v sidecaru.
- Poškozený konec posledního segmentu se při mountu zahodí.
- Čtení během eviction: segment má refcount čtenářů a eviction otevřený segment
  odloží. Kurzor pokračuje od dalšího existujícího segmentu.

### 4.3 Potvrzení (ack) inboxu
- V RAM je bitmapa nad živým rozsahem id `in/` (32 768 bitů = 4 kB). Uložená je
  v `acks`.
- `unacked=1` prochází bitmapu a čte jen segmenty s nepotvrzenými zprávami.
- Ack na id, které už bylo vyřazené, se ignoruje.

### 4.4 Kvóty, retence, eviction
- Limit podle **obsazených bloků** (LittleFS alokuje celé 4 kB bloky na soubor),
  celkem max 60 % oddílu (~4.7 MB):

| Část | Bloky |
|---|---|
| `ob/` 150 souborů × 1 blok | 0.6 MB |
| `reasm/` 64 × 1 blok | 0.26 MB |
| checkpoint + tmp + log, `acks`, `meta`, konfigurace, klíče | ~0.15 MB |
| archiv segmenty **včetně sidecarů**, in : out = 55 : 45 | **≤ 3.5 MB** |

- Kvóta archivu se hlídá přes skutečně obsazené bloky (`LittleFS.usedBytes()`
  a velikosti souborů zaokrouhlené na blok).
- Retence podle stáří (výchozí 90 dní).
- Čísla segmentů jsou monotónní a nikdy se nepoužijí znovu.
- Eviction segmentu `out/` zahodí jeho čekající položky v tabulce reportů (čítač
  `reports_dropped`).
- Eviction: vždy nejstarší segment proudu, **nikdy nejnovější**. Spouští ji
  překročení bajtové kvóty, stáří, nebo počet živých id v `in/` > 32 768
  (kapacita bitmapy).
- Eviction maže i nepotvrzené příchozí. Pak se zvedne čítač
  `inbox.unacked_evicted`, alarm a webhook `inbox.evicted`. Integrátor musí
  potvrzovat; kvóta `in/` (~1.9 MB) odpovídá zhruba 10–15 tisícům běžných SMS.
- „Purge textu po ack“ ve v1 **není** (nesedí na append-only). Platí retence
  podle stáří.
- M3 změří mount, rebuild indexů, nejhorší latenci appendu při plné kvótě
  a latenci create/delete v adresáři se 150 soubory.

### 4.5 ID, boot, čítače
- `id` je monotónní per proud. Při bootu se vezme max z `meta`, ze **všech záznamů**
  nejnovějšího segmentu (ten se stejně čte kvůli poškozenému konci) a ze stavu
  outboxu, takže se nikdy nerestartuje.
- `instance_id` (64 bit, nový po formátu FS / factory resetu) je v `/status`
  i v odpovědích.
- Rebuild indexů při bootu:
  - zdroje: `state.ckp` + log, `reasm/`, `acks`, souhrny segmentů, dedup z konce
    `in/`, idempotence ze stavu outboxu + posledních segmentů `out/`;
  - následuje rekonciliace (níže);
  - dokud neskončí, API vrací 503 + `Retry-After`;
  - pokud trvá > 3 s (M3), přidá se kontrolní bod do `meta`.
- Rekonciliace při bootu (každá vícesouborová sekvence):
  - `ob/<id>` bez záznamu `queued` ve stavu → smazat. Klient nedostal 202, takže
    se zpráva neposílá;
  - stav odkazuje na chybějící `ob/<id>` → část `failed` s chybou `storage`,
    alarm;
  - snapshot v segmentu bez položky sidecaru → sidecar se doplní ze záznamů
    segmentu;
  - snapshot i stav outboxu se stejným id → ponechá se archiv, `ob/` se smaže;
  - checkpoint přejmenován, ale log nevynulován → přehrávají se jen záznamy se
    seq > seq checkpointu;
  - části v `reasm/`, které už jsou v archivu (hash) → smazat.
- Čítače nákladů (hodinové/denní, globální a per klíč) jsou součástí stavu
  v checkpointu. Změny jdou do logu se záznamem `sent`, takže přežijí restart
  i checkpoint.
- Čítače zápisů a erase jsou v `/status`.
- Zápisy jsou dávkované (jeden sync na operaci modemu), nic se nezapisuje
  periodicky.

### 4.6 Implementace úložiště (upřesnění a odchylky)
Kód: `src/Store/` (čisté C++ nad rozhraním `Store::Fs`, nativní testy
včetně pádu před každou operací se soubory a I/O chyby u každé operace;
`docs/testing.md`).
- Úložiště zpráv je pod `/ms/` (`/ms/ob`, `/ms/in`, `/ms/out`, `/ms/reasm`,
  `state.log`, `state.ckp`, `acks`, `meta`); smazání úložiště zpráv nesahá
  na konfiguraci.
- **Doručenky se ukládají i do `in/`** jako záznam typu REPORT (bez id
  inboxu, v `GET /inbox` nejsou): spárovaná i nespárovaná doručenka zůstane
  pro audit a její hash je v dedup okně, takže doručenka, kterou modem
  nabídne znovu po restartu, se nepřiřadí podruhé. Pořadí: přepis položky
  sidecaru → záznam `report` ve stavovém logu → záznam v `in/` → ack.
- Vícedílná zpráva delší než 10 částí se uloží po kusech nejvýš 10 částí,
  každý kus jako `incomplete` (záznam snapshotu má nejvýš 2 kB; bufferu
  stačí 2 kB místo 6 kB).
- Souhrny uzavřených segmentů jsou v `meta` (zapisuje se při rotaci
  a eviction). Při bootu se čte `meta`, výpis adresářů, celý nejnovější
  segment každého proudu a pro dedup okno ještě předchozí segment `in/`.
  Segment bez souhrnu (pád mezi rotací a zápisem `meta`) se přečte celý,
  souhrn chybějícího segmentu se zahodí, starší segment `out/` bez
  sidecaru je přerušená eviction a dokončí se.
- Položka outboxu (64 B) má `sent_at` jako posun od `created_at` v 4 s
  krocích a kód chyby jeden na zprávu (poslední; selhaná část zastaví
  zbytek, takže chybová část je vždy jedna). Přesný `sent_at` je v tabulce
  reportů a ve snapshotu.
- Položka tabulky reportů (24 B) nese `validity` místo `report_deadline`
  (deadline se dopočítá). Položky po deadlinu a zahozené (plná tabulka) se
  nelogují: sidecar ukazuje „čeká“ a položka v RAM chybí = `dropped`,
  zpráva je finální `sent`. Eviction segmentu `out/` zapíše záznam
  `segdrop`, takže přehrání logu je deterministické.
- Index idempotence je součástí checkpointu a logu (záznam `queued` nese
  hash klíče a těla), nerekonstruuje se ze segmentů `out/`.
- Fronta webhooků: zatím jen rezervované typy záznamů logu (`whq_add`,
  `whq_done`), struktura v M5.
- Flash permit bere každá jednotlivá operace se souborem (append jednoho
  záznamu, zápis nejvýš 4 kB, rename, remove), ne celá dávka; checkpoint
  (~25 kB) se zapisuje po 4 kB kusech, mezi nimi je permit volný.
- Archivace, kterou přerušila I/O chyba po zápisu snapshotu, se při
  dalším pokusu dokončí od snapshotu (nikdy druhý snapshot); nejvýš 4 takové
  rozpracované zprávy, pak archivace čeká.
- Kontrola celého oddílu: housekeeping každých 10 min porovná obsazení
  LittleFS s 60 % a při překročení vyřadí nejstarší segment většího proudu.
- Bench (`-DSMSGW_BENCH_TESTS`): odesílání startuje pozastavené (restart
  při testu chyb nikdy sám nepošle testovací zprávu). Povolená čísla bench
  odesílání jsou v `SMSGW_BENCH_ALLOW` jen v lokálním, git-ignorovaném
  `src/Web/BenchAllow.local.h` (skutečné telefonní číslo nikdy v repu);
  bez něj bench nepošle nic. Navíc nepřidělené `+999123456789` (M2: síť
  odmítne s CMS 21) pro cestu `failed`.
- **Poškozená data a chyby čtení:**
  - torn tail je jen neúplný poslední záznam na konci souboru (zahodí se);
  - chyba čtení (pread, readdir, stat) není poškození: open selže, store
    není ready, nic se neopraví ani nesmaže, StoreTask zkusí open znovu
    za 30 s; za běhu se krok odloží (odesílání části, archivace, reasm);
  - záznam segmentu s chybou CRC / struktury, za kterým následují další
    data: hledá se další platná hlavička + CRC (na násobcích 4 B), poškozený
    úsek se přeskočí a ponechá, alarm `storage.corrupt`, pozdější záznamy
    platí; id nikdy pod žádnou uloženou značku (`meta`, `acks`,
    checkpoint, pozdější záznamy);
  - poškozený záznam ve `state.log` (ne neúplný konec) nebo poškozený
    checkpoint = ztráta stavu: každá nefinální část je `unknown` (nikdy se
    nepošle znovu), každé `ob/` se vrátí do outboxu jako `unknown`
    a v tomto bootu se žádné `ob/` nemaže jako „nepřijaté“; alarm
    `storage.state_lost`. Rozhodnuto konzervativně: raději `unknown` než
    duplicita nebo ztracená zpráva, které klient dostal 202;
  - poškozená část v `reasm/` se smaže a zbytek skupiny se uloží jako
    `incomplete` (alarm);
  - záznam nalezený hledáním za poškozeným úsekem platí jen tehdy, když
    plynule navazuje: jeho seq (a v `in/` id) je nad posledním dobrým nejvýš
    o tolik, kolik záznamů se do poškozených bajtů vejde (bajty / 32 + 2),
    a záznam hned za ním (pokud tam je platný) má seq o 1 vyšší. Výchozí
    seq a id otevřeného segmentu jsou v `meta` (zápis při rotaci); když
    nejsou známé (poškozený první záznam jiného segmentu, ztracené `meta`),
    přijme se jen záznam s platným následníkem nebo končící přesně na konci
    souboru. Blok ve tvaru záznamu uvnitř dat (8bit SMS ho může obsahovat)
    se tak nepřijme;
  - poškození až do konce segmentu: ztracené záznamy mohly mít přidělená
    (a potvrzená) id, proto další id jde nad ně: nejvyšší id, které ukazují
    data (záznamy všech segmentů, id před otevřeným segmentem z `meta`),
    + 1 + bajty / 32 zaokrouhleno nahoru. Počítá se jen z dat, ne z dalšího
    id v `meta` (to už podlahu obsahuje), takže je při každém bootu stejné
    a další id se zvedne nejvýš jednou; `meta` drží další id z bootu
    a navazující záznam se smí od posledního dobrého id odchýlit až po něj
    (+ rezerva);
  - čtecí odpověď se odesílá pod mutexem: `pause()` knihovny 3.7.4 drží
    request jako `shared_ptr(this, doNotDelete)` a cesta odpojení v AsyncTCP
    ho smaže hned po návratu našeho `onDisconnect` (ten mutex bere), takže
    zamčený `shared_ptr` ho nedrží naživu. Zbývající teoretické riziko:
    `send()` zavře spojení synchronně v loop tasku (rekurzivní mutex,
    bez deadlocku);
  - okno jednoho záznamu: poškozený bajt délky v **posledním** záznamu
    `state.log` nebo segmentu, který ukazuje za konec souboru, nejde
    odlišit od přerušeného zápisu; záznam se zahodí jako neúplný (čítač
    `log_torn_records` v `/diag/store`, u segmentu `torn_tails`).
  - **Pro dokumentaci API (M4):** stav `unknown` po alarmu
    `storage.corrupt` / `storage.state_lost` může znamenat i „nikdy
    neodesláno“ (část se po ztrátě stavu označí `unknown`, i když ještě
    čekala ve frontě); nikdy ale „odesláno dvakrát“. Zdokumentováno v `docs/api.md`
    (tabulka stavů).
- Housekeeping: kroky (archiv, reasm, TTL, eviction, kontrola oddílu,
  checkpoint) se odkládají každý zvlášť; krok, který selhává, nezastaví
  ostatní. Odesílání přeskočí zprávy po TTL.
- Přijatý záznam, který nejde uložit, zůstane v poolu a zkouší se každých
  30 s bez omezení (bez ack zůstane v modemu); plný pool nebo store, který
  není ready, záznam odmítne a modem ho nabídne znovu.
- Počet nepotvrzených vyřazených zpráv se zapíše do `meta` dřív, než
  segment zmizí (`countedSeg`: přerušená eviction ho nepočítá dvakrát).
- TP-ST 0x80–0xFF (rezervované) se ukládá jako 0x7F (`failed`), nesmí se
  plést se značkami sidecaru 0xFD–0xFF.
- **MR po restartu modemu začíná znovu** (M0: 0, 1, 2, …). Do 72 h pak
  může existovat víc čekajících částí se stejným MR a příjemcem; rozhoduje
  časové okno (`sent_at` ≤ čas reportu ≤ deadline) a SCTS ±2 min, jinak
  nejnovější. V nejhorším případě se report přiřadí jiné části téže
  dvojice MR + příjemce (dokumentované omezení).
- Čtecí joby mají skutečný HTTP status: request se pozastaví (`pause()`)
  a odpověď (200 / 404 / 503 + `Retry-After`, s délkou obsahu) pošle
  `loop()`, až je job hotový; odpojení klienta a odeslání odděluje mutex.
- StoreTask má prioritu loop tasku (1) a stack 6 kB (změřeno max ~3.9 kB);
  watchdog loop tasku (10 s) se při časovém sdílení krmí každý průchod.

## 5. API v1 (JSON, prefix `/api/v1`, OpenAPI soubor v repu od M4)

### 5.1 Auth a limity
- `Authorization: Bearer <token>`.
- Max 4 klíče, scope `send` / `read` / `admin`.
- Token má 128 bit z HW RNG, ukládá se jako SHA-256, porovnání v konstantním čase
  a zobrazí se jen při vytvoření.
- U klíče se vede `last_used`: v RAM, na flash nejvýš jednou za hodinu.
- Špatné tokeny: jen throttle neúspěšných pokusů (globální token bucket → 429).
  Request s platným tokenem se **nikdy** neodmítne – za proxy mají všichni
  klienti stejnou IP.
- Všechny klíče a stav mimo NVS (v LittleFS, atomický zápis přes `ConfigManager`).

### 5.2 Endpointy
| Metoda | Cesta | Scope | Popis |
|---|---|---|---|
| GET | `/healthz` | – | 200/503 bez detailů |
| GET | `/status` | read | fw, api_version, instance_id, modem/SIM/operátor/signál/registrace, fronty, úložiště, alarmy, heap, čítače |
| POST | `/sms` | send | `{to, text, encoding?, report?, validity?, ttl?, priority?: "high"\|"normal", ref?}` → 202 až **po trvalém zápisu**: `{id, status:"queued", parts, encoding}` |
| GET | `/sms/{id}` | read | zpráva + části |
| GET | `/sms?cursor=&limit=&ref=&from=&to=` | read | archiv odeslaných v pořadí archivace. Neprůhledný `cursor` (segment + pořadí), ne id: zprávy se archivují mimo pořadí id. Sken max 4 segmenty na request; `has_more` + `next_cursor` i při 0 výsledcích. Pozdější změna stavu (např. `delivered`) zprávu znovu nevypíše → `GET /sms/{id}` nebo webhook |
| GET | `/sms/active` | read | queued/sending/čekající na report (z RAM indexu) |
| POST | `/sms/{id}/cancel` | send | jen `queued` části; jinak 409 |
| GET | `/inbox?since_id=&limit=&unacked=1` | read | přijaté |
| GET | `/inbox/{id}` | read | jedna zpráva |
| POST | `/inbox/ack` | read | `{ids:[…]}` max 50 |

Hodnoty:
- `limit` max 50, výchozí 20;
- inbox: `next_since_id` + `has_more`; sent log: `next_cursor` + `has_more`;
- stránka je omezená render bufferem 8 kB (může skončit dřív než `limit`), odpověď s HeapGuard admission (viz 2).

Časy:
- ISO-8601 UTC;
- u příjmu `received_at` + `scts` (s TZ);
- `time_valid:false` bez NTP i síťového času.

Odchozí záznam obsahuje `key_id`, `ref`, `attempts`, `error_code` po částech.
Stav `unknown` po alarmu `storage.corrupt` / `storage.state_lost` může
znamenat i „nikdy neodesláno“ (§4.6); dokumentace API to uvede.

### 5.3 Idempotence
- Hlavička `Idempotency-Key` (max 64 znaků), platí v rámci API klíče
  (hash zahrnuje `key_id`).
- Tabulka v RAM má 500 položek × 12 B.
- Hash klíče + hash těla se ukládají v záznamu odchozí zprávy a index se
  rekonstruuje při bootu. Retence 24 h / posledních N.
- Replay vrátí původní id a odpověď. Stejný klíč a jiné tělo → 422.
- Opětovné odeslání zprávy `unknown` vyžaduje nový klíč (dokumentace).
- `ref` je jen klientská korelace (vrací se ve webhoocích a dá se podle něj
  filtrovat).

### 5.4 Chyby
Obálka `{"error":{"code":"…","message":"…"}}` se stabilními kódy.

| Kód | Kdy |
|---|---|
| 400/422 | validace |
| 401 / 403 | chybí token / chybí scope |
| 404 | neexistuje |
| 409 | cancel nejde |
| 413 | tělo příliš velké |
| 429 + `Retry-After` | rate/cost limit |
| 503 | fronta plná (150 zpráv; při ~1 s na část se vyprázdní za minuty), storage chyba, nízký heap, rebuild, údržba (OTA) |

Modem dole → `POST /sms` dál vrací 202 a stav je vidět v `/status`.

### 5.5 Webhook (1 URL v1)
- Události:
  - `sms.received`, `sms.status`;
  - systémové: `modem.down`, `modem.up`, `sim.error`, `storage.full`,
    `storage.modem_full`, `queue.full`;
  - `heartbeat` (volitelný, à N min).
- Každá událost má `event_id`. Payload se renderuje při odeslání, takže
  `sms.status` nese **aktuální** stav v okamžiku doručení webhooku, ne stav
  v okamžiku události. Integrátor ho bere jako „stav je teď X“ (dokumentace).
- Dávkování: až 20 událostí, max 4 kB těla (statický buffer). Větší událost jde sama, text zkrácený s `truncated:true` a plná zpráva je přes API.
- Podpis: hlavičky `X-Timestamp` + `X-Signature: HMAC-SHA256(secret, ts + "." + body)`.
  Když není platný čas, `X-Timestamp` = `0` a přidá se `X-Time-Valid: false`.
  Ochrana proti replay je pak jen přes `event_id` (dokumentace).
- Doručení:
  - at-least-once, bez řazení;
  - 2xx = doručeno; webhook **nepotvrzuje** inbox (ack zůstává explicitní);
  - retry s backoffem (max 24 h);
  - fronta je omezená bajty (reference ve stavovém logu, viz 4.1). Při přetečení se zahazují
    nejstarší události (i `sms.received`; inbox jde dál pollovat), čítač
    `webhook.dropped`;
  - `webhook.backlog` v `/status`.
- HTTPS (od 0.7.0, §5.9):
  - povinně ověřený certifikát (bundle CA ve flash, vlastní CA PEM nebo pin
    otisku SHA-256 certifikátu serveru);
  - „insecure“ jen explicitně a viditelně (stránka Notifications červeně,
    `/status` `tls_verify`, alarm `notify.tls_insecure`); nikdy automatický
    přechod z ověřeného režimu na insecure ani na HTTP;
  - žádné redirecty, jen POST;
  - na TLS čeká webhook (`tlsFits()`, jedna relace naráz). Běžící relace
    rezervuje svůj zbývající růst ve všech přijetích (API těla, stránky;
    Status stránka výjimkou, změřeno); API odpovědi se pouštějí podle
    `HeapGuard::admit`, ne plošným zákazem.
- Doporučení v dokumentaci: protože API je HTTP v izolované síti, webhook na HTTP
  přes stejnou proxy/VLAN úplně odstraní TLS z brány.

### 5.6 Implementace API (upřesnění a odchylky)
Kód: `src/Api/` (čisté C++, nativní testy `test_api_json`, `test_api_units`,
`test_api_store`), `src/Web/ApiServer.h` (handler, odložené odpovědi),
`src/Web/ApiKeys.h` (klíče a nastavení nákladů), dokumentace
`docs/api.md` a `docs/openapi.yaml`.
- **JSON: vlastní striktní parser místo ArduinoJson** (`Api/JsonIn.h`).
  ArduinoJson 6 slučuje opakovaný klíč do poslední hodnoty, osamocený
  UTF-16 surrogate dekóduje na smetí a neplatné UTF-8 propustí; API to
  musí odmítnout (400). Parser je zero-copy: řetězce se odescapují na
  místě v bufferu jobu a ukončí NUL. „Dokument“ je tabulka 96 uzlů
  (3 kB) v render bufferu, za ní buffery 10 částí PDU (1.6 kB); zápisový
  job je ve StoreTask celý (parse, validace, kódování, zápis) dřív, než
  skončí, čtecí job render buffer vyrenderuje a zkopíruje před návratem –
  oba jen ve StoreTask, jeden job po druhém, takže se nepřekrývají.
- Ověření tokenu a odmítnutí (403 AP, 404/405, 401/429, 403 scope,
  413 > 4 kB, 415 bez `application/json`, 400 Idempotency-Key) proběhnou
  **na konci hlaviček**, dřív než se přečte bajt těla; odpověď jde ven
  hned a tělo patch zahodí nepřečtené (`_onPoll` zavře spojení až po
  odeslání odpovědi, „100 Continue“ se po odpovědi nepošle). Ověřený
  request s tělem ≤ 4 kB má limity přihlášené session (6.4): nepočítá se
  mezi pre-login „velké“ requesty; heap gate, deadline příjmu a 30 s
  lifetime platí dál.
- Tělo se přijímá do alokace requestu (`_tempObject`, ≤ 4 kB, HeapGuard)
  a na konci requestu ji **převezme zápisový job** (žádná druhá
  kopie). Do úspěšného předání ji vlastní request (uvolní ji knihovna
  s requestem), od předání slot: uvolní ji StoreTask – po dokončení jobu,
  nebo když vezme z fronty zrušený (CANCELLED) slot; `_tempObject` se
  vynuluje, aby ji knihovna neuvolnila podruhé. Pomalý klient tak nedrží
  slot jobu. Pool 2 × 392 B (parametry + odpověď 256 B; v prvním kole
  M4 2 × 4 220 B se statickou kopií těla).
- Čtecí stránka po dokončení jobu přejde do vlastnictví odpovědi
  (`StoreTask::take`) a slot čtecího jobu je hned volný (v M3 ho držela
  odpověď až do konce přenosu: pomalý klient blokoval 1 ze 4 slotů).
- Idempotence: hash klíče = SHA-256 (uid API klíče + hlavička), uid je
  náhodné 32bitové id klíče, ne slot (nový klíč v uvolněném slotu nevidí
  záznamy starého). Hash těla je přes normalizovaný request (číslo
  v E.164, výchozí hodnoty doplněné). Retence 24 h se počítá z `created_at`
  zprávy (outbox, jinak archiv); zpráva už neuložená (vyřazená retencí)
  klíč uvolní; bez platného času se stáří nezná a klíč platí dál (raději
  replay než druhá zpráva). Replay vrátí původní tělo 202 a hlavičku
  `Idempotent-Replayed: true`.
- Ochrana nákladů (6.3): API bere jen mezinárodní čísla (PduSubmit kóduje
  jen TOA 0x91, krátké kódy bez „+“ tedy nejdou poslat vůbec). Pod +420
  allow-list: jen 9 číslic začínajících 2–7; vše ostatní
  (0xx, 1xx, 8xx, 9xx, krátká / dlouhá čísla) jen s výjimkou admina; jiné
  povolené předvolby mají jen kontrolu délky (bez ochrany proti premium).
  Limity se počítají po částech: odeslané v hodině / dni (čítače ze
  stavového logu) + **ještě čekající ve frontě** + nová zpráva, takže
  dávka zpráv ve frontě limit nepřeskočí. Bez platných hodin se čítače
  nepřetáčejí (bezpečný směr). Výchozí globální limity 200 / h,
  1 000 / den, per klíč žádné.
- Klíče a nastavení nákladů jsou v jednom souboru `/api.bin` (magic,
  verze, CRC-32), atomicky tmp + rename pod permitem v loop tasku
  (`Web/ApiKeys.h`, ne přes `ConfigManager`, nastavení UI se tam neplete);
  `last_used` v RAM, na flash s další změnou nebo nejvýš jednou za hodinu.
  Poškozený soubor → `/api.bin.corrupt`, žádné klíče (nikdo se nedostane
  dovnitř), výchozí nastavení nákladů. `key_id` v záznamech = slot 0..3.
- Upřesnění endpointů: `validity` a `ttl` v sekundách (60 – 259 200);
  neznámá pole těla → 400; `GET /sms` filtry `from` / `to` = rozsah
  `created_at` (ISO-8601), `ref` přesná shoda; kurzor = 20 hex číslic
  (segment, pořadí, kontrola SHA-256 přes `instance_id`): změněný,
  cizí nebo z doby před smazáním úložiště → 400 `invalid_cursor`;
  `GET /sms/active` má `truncated`, když se fronta + čekající reporty
  nevejdou do 8 kB. Cancel zruší všechny ještě čekající části, i když už
  některé odešly (výsledek `partially_sent`); 409 při odesílané části
  nebo když už nic nečeká. `/healthz` = úložiště otevřené a bez chyby
  úložiště (modem ne). Retry-After: busy / timeout / low_memory 1 s,
  not_ready 5 s, queue_full / storage_error 30 s, maintenance 60 s,
  limity do další hodiny / dne (UTC).
- Webový server přijímá nejvýš 6 requestů naráz (M1): sedmé spojení se
  při prvních datech resetuje (při burstu 16 POST naráz změřeno 3 ×).
- Bench: čtecí stránky M3 `/diag/bench/inbox|sent|sms|active` a
  `/diag/bench/send` nahradilo API; bench build posílá dál jen na čísla
  z `BenchAllow.local.h` (+ nepřidělené +999…) a nově
  `POST /api/v1/bench/sending` (scope admin, jen bench) uvolní / pozastaví
  odesílání.

### 5.7 Implementace webhooku a e-mailu (upřesnění a odchylky)
Kód: `src/Notify/` (čisté C++: `Events.h`, `Config.h`, `Hmac.h`,
`Backoff.h`, `Smtp.h`, `Mime.h`, `Mail.h`, `Render.h`; úloha
`NotifyTask.h`), fronta `src/Store/EventQueue.h`, nativní testy
`test_notify_units`, `test_notify_smtp`, `test_notify_queue`.
- **Původně (varianta A): webhook jen HTTP.** URL
  `https://` se v nastavení odmítne („TLS is not available in this
  version“). Kód má místo pro TLS (`NotifyTask::tlsFits()`, jedna TLS
  relace naráz), TLS se neimplementuje; o TLS pro webhook i SMTP se
  rozhodne na konci podle zbylé RAM. *Nahrazeno ve 0.7.0 (§5.9): HTTPS
  webhook a SMTP STARTTLS / SMTPS.*
- **Jedna úloha `notify`, dva kanály** (webhook, SMTP), jeden buffer těla
  4 kB – alokovaný jen na průchod, který něco posílá (+4 kB
  v klidu); kanály se obsluhují po sobě, nikdy neposílají naráz. Před
  každým spojením kontrola heapu (≥ 20 kB volno + tělo, největší blok
  ≥ 6 kB) a žádné odesílání, dokud běží AP (setup / recovery, ~30 kB):
  odklad, ne chyba (stav „held: ...“). Jedna statická kopie nastavení
  (uložené nastavení předá `save()` na heapu, úloha si ho převezme).
  Jméno serveru řeší DNS klient lwIP bez vlastního timeoutu (čeká jen
  úloha `notify`): doporučeno zadat IP.
  Každý krok sítě má vlastní timeout (connect 5 s, odeslání 10 s, stavový
  řádek odpovědi 10 s; SMTP krok 30 s) a běží jen v této úloze, takže
  StoreTask, AsyncTCP ani `loop()` nikdy nečekají na síť. Stack úlohy
  4.5 kB (změřeno), ne 10 kB z plánu (bez TLS).
- **Fronta událostí (`whq`) ve stavovém logu**: 256 položek × 12 B (ref,
  čas, typ, aux), `event_id` = pořadové číslo (monotónní, perzistentní,
  nikdy znovu). Záznamy logu: `WhqAdd` (id, typ, aux, ref, čas),
  `WhqDone` druh 0 (kanál, kurzor) a druh 1 (zapnuté kanály); celá fronta
  je v checkpointu (verze 2, verze 1 z M4 se čte bez fronty). Přehrání
  logu postaví stejnou frontu včetně zahozených.
- **Kurzor per kanál**: každý kanál má kurzor = id první události, kterou
  ještě nedoručil. Doručená dávka (nebo vzdaná, nebo jen odfiltrované
  události) posune kurzor záznamem `WhqDone`; událost z fronty zmizí,
  až jsou za ní kurzory všech **zapnutých** kanálů. Vypnutý kanál nic
  nedrží; zapnutý kanál začne od další nové události (žádná záplava
  starých). Plná fronta zahodí nejstarší událost a každý zapnutý kanál,
  který ji ještě nedoručil, ji započítá do `dropped`.
- Do fronty jde událost, jen když ji chce aspoň jeden zapnutý kanál
  (třídy: přijaté, stav odeslaných, systémové); filtr kanálu se uplatní
  při renderování (přeskočené události posunou kurzor).
- `sms.status` vzniká při výsledku části (jen když zpráva není `queued` /
  `sending`), zrušení, TTL a doručence. Nová změna zprávy, která už má ve
  frontě `sms.status`, na který žádný kanál ještě nesáhl, se nepřidá
  (payload se stejně renderuje při odeslání); událost v dávce na cestě
  (`inflight`, RAM) se nepoužije, takže změna během odesílání má vlastní
  událost.
- Pořadí zápisu: snapshot zprávy → záznam `WhqAdd`. Výpadek napájení mezi
  nimi (nebo selhaný zápis záznamu) ztratí nejvýš událost poslední
  zprávy; při bootu se dopočítá (`lastInId` v checkpointu / záznamech:
  nejnovější id inboxu přesně o 1 nad posledním rozhodnutým →
  `sms.received` se zařadí; `lastInId` se posune jen po úspěšném zápisu,
  nebo když událost nikdo nechce). Záznam o zapnutí kanálů (`WhqDone`
  druh 1) nese nejnovější rozhodnuté id inboxu, takže zpráva, která přišla,
  když ji nikdo nechtěl, se po zapnutí a restartu „neopraví“. U
  `sms.status` se ztracená událost nedopočítává (stav je uložený, API ho
  vrátí) – zdokumentováno.
- **Strop `event_id` mimo stavový log**: id se rezervují po
  blocích 1 024 (> kapacita fronty 256) v `meta` (rozšíření za souhrny
  segmentů – 0.4.0 čte verzi 2 a koncové bajty ignoruje); `meta` se zapíše,
  než id dosáhne stropu, tedy nejvýš 1 × za 1 024 událostí. Při každém
  bootu se ztrátou stavu (poškozený checkpoint nebo log uprostřed) jde
  další id na strop – nad všechna kdy přidělená, bez ohledu na hodiny;
  události ve frontě, které tím zmizí, se započítají do `dropped`. Další
  boot už nic nezvedá (idempotentní, monotónní). Úložiště bez stropu
  (z první verze M5): epoch při platných hodinách.
- **Downgrade**: checkpoint má verzi 1 (čitelnou 0.4.0), dokud je fronta
  v počátečním stavu (žádné id nepřiděleno, žádný kanál zapnutý); 0.5.0,
  která notifikace nikdy nepoužila, jde vrátit na 0.4.0 beze ztráty. Po
  prvním použití notifikací je checkpoint verze 2: 0.4.0 ho vezme jako
  poškozený (`storage.state_lost`, nefinální části `unknown`) – downgrade
  pod 0.5.0 se pak nedoporučuje (README, release notes).
- **Renderování v StoreTask** (jediný čtenář úložiště) přes jeden
  statický job (`StoreTask::submitNotify`, žádná alokace): dávka max 20
  událostí / 4 kB; událost, která se nevejde do prázdné dávky, jde sama
  se zkráceným textem a `truncated:true`. `sms.received` = objekt
  `GET /inbox/{id}`, `sms.status` = `GET /sms/{id}` bez textu, vyřazená
  zpráva jen `{id, evicted:true}`.
- **Doručení**: 2xx = doručeno, jinak retry s exp. backoffem 10 s →
  max 15 min; dávka, která selhává 24 h (uptime, restart počítá znovu),
  se vzdá (`given_up`). Redirect se nesleduje (3xx = chyba). Webhook
  nepotvrzuje inbox. Podpis `X-Signature` = hex HMAC-SHA256(secret,
  `X-Timestamp` + "." + tělo); bez platného času `X-Timestamp: 0`
  a `X-Time-Valid: false`.
- Systémové události ze stavu (StoreTask, 1 × za s, hrana):
  `modem.down` (nemůže odesílat 60 s, po startu 5 min; quiesce OTA ani
  vypnutý modem nejsou výpadek), `modem.up`, `sim.error`,
  `storage.full` (oddíl ≥ 90 % nebo chyba zápisu), `storage.modem_full`,
  `queue.full`. `heartbeat` (volitelný) a test mají `event_id` 0, nejsou
  ve frontě a neopakují se.
- **SMTP kanál**: čisté SMTP na
  interní relay (25/587, bez TLS, doporučeno zadat IP), volitelně AUTH
  PLAIN / LOGIN (co server nabídne) s viditelným varováním „heslo jde
  nešifrovaně“, heslo jen pro zápis. EHLO jméno, From, ≤ 4 příjemci,
  filtr událostí, šablona předmětu (`{event} {from} {id} {gateway}`),
  hodinový limit. **Jeden mail na událost** (ne digest): jednodušší
  a mail odpovídá události; nad limitem se události přeskočí (limit
  četnosti, ne zdržení), počítají (`skipped`), další mail uvede jejich
  počet a po otevření okna bez dalších událostí odejde jeden souhrnný
  mail. 4xx / chyba spojení → retry s backoffem; 5xx před příjemci
  (pozdrav, EHLO, AUTH, MAIL FROM) = chyba kanálu → retry s backoffem,
  události čekají; 5xx u zprávy (všichni příjemci, DATA,
  zpráva) → mail se vzdá (čítač + poslední chyba v `/status`). Odpovědi se parsují striktně (víceřádkové, stejný kód,
  ≤ 512 znaků, ≤ 32 řádků). Příjemce odmítnutý 5xx se přeskočí, 4xx
  u příjemce zruší pokus před DATA (žádný duplikát u ostatních).
- Mail: UTF-8 text/plain, quoted-printable nebo base64 (co je kratší),
  předmět RFC 2047 (slova ≤ 75 znaků), řádky ≤ 76 / 78, dot-stuffing,
  `.` na začátku řádku v QP jako `=2E`. Hlavičky jen z ověřeného
  nastavení (CR/LF a řídicí znaky se v nastavení odmítnou) a čísel brány;
  text SMS jen v zakódovaném těle. Číslo odesílatele **ve výchozím stavu
  celé** (příjemci jsou zaměstnanci firmy; nastavení ho zamaskuje), text
  SMS ve výchozím stavu ano (nastavení), žádné odkazy. Do logu nikdy
  text SMS.
- Nastavení v `/notify.bin` (magic, verze, CRC-32), tmp + rename pod
  permitem v loop tasku (vzor `ApiKeys`); poškozený soubor →
  `/notify.bin.corrupt`, kanály vypnuté. UI: stránka **Notifications**
  (stav kanálů, formuláře, „Generate a new secret“ – zobrazí se jednou,
  tlačítka testu).
- **LittleFS (hardening ze závěru M3)**: měřeno stejně jako v M3 (in/ na
  kvótě 492 bloků s eviction, out/ 390 bloků, 3 000 appendů přijatého
  záznamu na variantu):
  - prebuilt konfigurace: průměr 74 ms, operací ≥ 300 ms 260, max 543 ms
    (při plnění až 1 008 ms);
  - jen větší okno lookahead (256 B = celý oddíl 2 016 bloků): beze změny
    (průměr 74 ms, ≥ 300 ms 261, max 596 ms) – **hypotéza M3 (alokátor)
    neplatí**; pomalé operace jsou kompakce metadatových párů adresářů
    (s `metadata_max` = blok 4 kB se plný log metadat přepisuje zhruba
    u každého 11. appendu);
  - `metadata_max` 1 kB + okno lookahead 256 B: průměr 62 ms, ≥ 300 ms
    **4 z 3 000**, max 728 ms; `verify` 0 problémů.
  - Nasazeno bez vlastního buildu ESP-IDF (`custom_sdkconfig` pioarduino =
    přestavba celých knihoven frameworku, z repa nereprodukovatelná):
    wrap `lfs_mount()` (`-Wl,--wrap=lfs_mount`, `Network/DriverConfig.cpp`)
    nastaví obě hodnoty v konfiguraci komponenty těsně před mountem;
    žádná není součástí formátu na disku. Změní se jen při přesně
    očekávané konfiguraci prebuilt komponenty (read / prog 128, blok 4096,
    cache 512, lookahead 128, žádné buffery, metadata_max 0), jinak mount
    beze změny a varování v logu. Zbývající vzácné operace ~0.7–1.7 s
    (rozdělení / spojení párů s alokací, eviction) zůstávají: modem čeká
    na permit až 5 s, chyby UART 0. Další krok, pokud by vadily: méně
    otevření / zavření souboru na záznam (držet append handle segmentu).
- **Zbytky M4**: zápisový slot jako čistá jednotka (`Store/WriteSlots.h`,
  randomizovaný nativní test s počítajícím alokátorem); `abandon()`
  uvolní slot v libovolném stavu (selhaný `park()` po prohraném cancel už
  slot neztratí); reset čítačů klíče se maže z čekajících až po úspěchu
  (checkpoint), jinak se opakuje za 30 s; `+420 700` (osobní čísla)
  blokováno bez výjimky.

### 5.8 Implementace admin UI (upřesnění a odchylky)
Kód: `src/Web/Pages.*` (stránky), `src/Web/WebForms.h` (čisté části
formulářů), `src/Store/StoreHtml.*` (stránky zpráv), `src/Web/WebServer.cpp`
(handlery), nástroj `tools/ui_test.py`, nativní testy `test_store_html`,
`test_web_forms`.
- **Navigace:** Status, Messages (Received / Sent and queued), Send test
  SMS, API keys, Cost protection, Notifications, Network (Ethernet, WiFi,
  LTE), System, Firmware, Logs, Log out. Navíc stránka **System**
  (časové pásmo, heslo admina, recovery AP, restart) – nikam jinam
  nepatří. Stránky bez cizích zdrojů, bez frameworku; JS jen
  `data-if` z M1 a odhad počtu částí na stránce Send (server rozhoduje).
- **Stránky zpráv jdou čtecími joby StoreTask** (design 2) jako stránky
  API: nové druhy `Read::UiInbox / UiInboxOne / UiSent / UiSms` renderují
  HTML (`Store/StoreHtml.h`) do sdíleného render bufferu, stránka se
  zkopíruje do vlastní alokace (HeapGuard v úloze) a buffer je hned
  volný; slot čtecího jobu se uvolní, jakmile si odpověď stránku vezme.
  Web vrstva ji posílá mezi hlavičkou a patičkou po kusech (chunked).
  Žádná jiná cesta do úložiště. Odpověď běží celá v úloze AsyncTCP
  (`RESPONSE_TRY_AGAIN`, dokud job neskončí), ne z `loop()`: stránka
  je hotová do ~0.1–1 s (knihovna se ptá znovu z pollu spojení);
  chybový stav (404, úložiště nedostupné) je stránka s vysvětlením
  a HTTP 200.
- Přijaté **od nejnovější**, max 50 na stránku, kurzor `before` = nejstarší
  zobrazené id (id inboxu jsou monotónní, stejný druh kurzoru jako
  `since_id`); segment se čte dopředu a jeho posledních N záznamů
  (offsety v statickém poli 50 × 4 B) se zobrazí pozpátku. Odeslané: na
  první stránce fronta (outbox z RAM), pak log odeslaných **od
  nejnovějšího** s neprůhledným kurzorem API (`Api/Cursor.h`, stejný
  formát i kontrola `instance_id`, význam „před touto pozicí“). Sken
  max 4 segmenty na stránku jako API. Stránka končí dřív (odkaz Older),
  když se další řádek nevejde do 8 kB; detail zprávy zkrátí text
  s poznámkou (celý je v API) – v 8 kB se vejde i 670 znaků `<`.
- **Escapování (6.2):** vše z SMS a od klientů (text, odesílatel včetně
  alfanumerického, příjemce, ref) jde přes `HtmlEscape`: kontrola UTF-8
  (chybný bajt = U+FFFD), surrogaty U+FFFD, řídicí znaky C0 / C1 jako
  mezery, `& < > " '` jako entity, **bidi řídicí znaky (U+202A–E,
  U+2066–9, U+200E/F, U+061C) viditelně jako `[U+202E]`**, ne použité;
  pole je navíc v `<bdi>`. Totéž `appendHtml` všech ostatních stránek.
  Nativní testy s nepřátelským obsahem + fuzz, na desce syntetické
  zprávy (bench `kind=text|alnum|raw`, `tools/ui_test.py hostile`).
- **Send test SMS** jde přesně cestou `POST /api/v1/sms`: formulář se
  zkontroluje (délky, název kódování), převede na JSON tělo a jde do
  zápisového jobu (striktní parser, validace, ochrana nákladů, outbox).
  Záznam má **key_id „web“** (vyhrazená hodnota 0xFE; v JSON API `null`,
  per-key limity žádné, platí globální), `ref` „web“. Formulář nese
  jednorázový `nonce` → `Idempotency-Key: web-<nonce>` v jmenném prostoru
  „WEB1“: druhé odeslání téhož formuláře (reload, dvojklik) je replay,
  ne druhá SMS. CR LF z prohlížeče → LF. Bench build: platí allowlist.
  Ack a cancel na detailu zprávy jsou zápisové joby `Ack` / `Cancel`
  (deadline 5 s s CAS jako API, odchod klienta = `abandonWrite`).
- **CSRF:** existující formuláře spoléhaly jen na SameSite=Strict.
  Doplněn **per-session token formuláře** (128 bit z DRBG, uložen u
  session) ve skrytém poli každého POST formuláře; upload firmwaru ho má
  v query stringu (data uploadu se zpracují dřív než pole těla) a ověří
  se už u prvního kusu dat. Navíc kontrola hlavičky `Origin` (když ji
  prohlížeč pošle, musí být tento host). Chyba = 403 a čítač
  `formRefused` v `/diag/heap`. Bench endpointy (`/diag/bench/*`, jen
  bench build) výjimkou – skripty se session cookie.
- **Status:** alarmy nahoře s vysvětlením, co znamenají pro zprávy,
  a odkazem tam, kde se řeší; alarmy úložiště jdou smazat tlačítkem
  „Clear the storage alarms“ (jen RAM, nový problém je zvedne znovu;
  `MessageStore::clearAlarms`). Varování „limity zamrzlé, dokud není
  platný čas“, recovery AP, instance_id, zdroj času.
- **Logs:** filtr úrovně a volitelný auto-refresh (meta refresh, bez JS).
  Logger ověřen: text SMS nikdy, čísla jen maskovaná (`Numbers::mask`
  u příchozích, odchozích, hovorů, doručenek); alfanumerický odesílatel
  (jméno, ne číslo) celý a escapovaný.
- **Nastavení:** všechny chyby formulářů jako HTML stránka s vysvětlením
  a cestou zpět (dřív holý text 400); ukládání dál jobem v `loop()`
  pod permitem.
- **Oprava nalezená při testech na desce:** odpověď API posílaná z `loop()`
  (pozastavený request) se mohla potkat s poll / ack téhož spojení
  v úloze AsyncTCP: knihovna pak poslala část těla před stavovým řádkem
  (1 z ~470 odpovědí při procházení inboxu). Patch knihovny
  bere v `_onPoll` / `_onAck` stejný rekurzivní zámek, který drží každé
  odeslání z `loop()` (`scripts/patch_asyncwebserver.py`); po opravě
  0 chyb ve stovkách stránek. Pořadí zámků: tento zámek je vnější; pod ním
  se berou jen krátké vnitřní zámky (logger, nastavení, fronta událostí),
  jejichž držitelé na něj nikdy nečekají; `loop()` ho drží přes `send()` (čeká
  jen na vlákno lwIP), AsyncTCP přes poll / ack / náš onDisconnect;
  vlákno lwIP ho nebere a na AsyncTCP nečeká – bez cyklu. Cena: poll /
  ack spojení čeká, než `loop()` dopošle jinou odpověď (ms).
- **Upřesnění (odpovědi a přijetí):**
  - chunked odpovědi, které čekají (`RESPONSE_TRY_AGAIN`), pošlou při
    prvním volání jeden bajt (nový řádek): knihovna 3.7.4 po TRY_AGAIN
    nechá hlavičku na další volání bez odečtení její délky od místa
    v socketu a velký první kus pak přetekl (konec ztracen – nález M3);
    týká se výsledkových stránek (Send, ack, cancel, joby `loop()`)
    i stránek zpráv;
  - `nonce` formuláře Send se vrací jen jako 16 malých hex číslic (jinak
    nový), v uvozovkách a escapovaný;
  - `POST /send` má přijetí podle skutečné špičky (blok těla 4 kB + stránka
    s escapovaným textem dvakrát), tělo JSON jde rovnou do bloku jobu
    (žádné kopie textu); `std::bad_alloc` v handleru = 503, ne pád
    (framework má C++ výjimky zapnuté);
  - **sdílené přijetí:** `HeapGuard::streaming()` počítá odpovědi, které
    jdou ven (těžké stránky webu + čtecí stránky API), a každé přijetí
    (stránky, tělo API, kopie stránky v StoreTask) počítá s jejich
    růstem `ACTIVE_GROWTH` – dřív každé vidělo jen okamžitý volný heap;
  - odhlášení POST s tokenem (GET jen ukáže tlačítko), `Referrer-Policy:
    no-referrer` na všech stránkách, token uploadu se z adresního řádku
    odstraní (`history.replaceState` v `a.js`);
  - zápisové joby (2) sdílí admin (Send, ack, cancel) s API: při burstu
    API dostane admin „busy, try again“ (zdokumentováno);
  - kontrola `Origin` porovnává s hlavičkou `Host`: reverzní proxy musí
    `Host` zachovat (docs/api.md, README).
  - formulář Send přijme tělo až 8 kB (přihlášená session): nejdelší
    text, který API vezme (670 znaků UCS-2), má po URL-kódování
    prohlížečem ~4.4 kB, víc než 4 kB ostatních formulářů;
  - nalezeno při testech: tři klienti, kteří po odmítnutí 503 hned
    opakovali (nástroj, ~80 requestů/s), spolu se stresem API
    způsobili reset watchdogem úlohy `loop` (async_tcp má vyšší prioritu
    na stejném jádře; `loop` stál v `Uplink::process`). Odmítnutí
    přijetím teď nese `Retry-After: 1`, nástroj ho dodržuje; po resetu
    watchdogem se do logu zapíše krok, ve kterém `loop` stál
    (`gwLoopStep`, RTC).
- **Zahlcení požadavky:**
  - příčina změřena (`/diag/tasks`, běhové čítače FreeRTOS, bench):
    **vyhladovění, ne blokování** – při 92 requestech/s async_tcp
    (priorita 10, bez přiřazeného jádra) běžel 86 % jádra 1, úloha `loop`
    0.1 %, IDLE1 0.1 % (jádro 1 nikdy volné), jádro 0 61 % volné;
    breadcrumb stál vždy na místě, kde `loop` přišel o CPU (krok 1 / 14);
  - oprava 1: úloha async_tcp po každých **10 ms** zpracování událostí
    (součet, prodlevy se nepočítají) usne na **2 ms** (patch AsyncTCP,
    `gwAsyncYields`): úlohy jejího jádra dostanou CPU vždy, priorita
    i jádro zůstávají (časování M1 beze změny);
  - oprava 2: **brána nových spojení** v `accept` (vlákno lwIP,
    `Web/RateGate.h`): 40 spojení/s celkem (burst 80), 30/s z jedné
    adresy (burst 60, 8 adres LRU); spojení nad limit se hned resetuje,
    request se vůbec nepřečte. Klienti za jednou proxy sdílí její limit
    (docs/api.md);
    dva a více hostů, kteří zahlcují současně, vyčerpají společně celkový
    limit 40/s: po dobu zahlcení se pak u `accept` resetuje i většina
    spojení ostatních klientů (bez restartu, beze ztráty dat; po konci
    zahlcení obsluha hned pokračuje);
  - watchdog se nezvyšoval ani nevypínal;
  - zbytky: blok těla pod RAII (výjimka mezi `malloc` a předáním),
    `bad_alloc` neposílá druhou odpověď na už odeslaný request, počítadlo
    `streaming` bez podtečení a s horní mezí, formulář Send 4–8 kB má
    všechny limity formuláře (heap, deadline, 30 s) a heap se ověří už
    u hlaviček;
  - akceptace (8 klientů bez Retry-After, 240 s, souběžně stres API,
    v okně AP i mimo): stránky / bez přihlášení / holá spojení – **0
    resetů**, čítače modemu beze změny, nejdelší mezera úlohy `loop`
    1.1–2.3 s (s bránou), heap nejníž 11.6 kB. Podporovaná konfigurace
    je jen s bránou; běh bez brány (jen yield, 99 requestů/s: 0 resetů,
    mezera 4–5 s, heap 8.9 kB) je měření, ne zaručená vlastnost.
  - Paměť (§7): statická RAM release 117 976 B (+224 B brána), flash
    1 481 956 B; bench v klidu 69–71 kB.
- **Zbytky M5:** (a) při běžícím AP přísnější přijetí API
  (`HeapGuard::AP_RESERVE` 10 kB navíc u těla requestu a kopie čtecí
  stránky; admin stránky beze změny); (b) souhrnný mail se vzdá po 24 h
  nebo při 5xx pro zprávu (`Notify::giveUpMail`, stejné pravidlo jako
  mail události); (c) `NotifyTask::save()` hlásí úspěch, když je soubor
  zapsaný, a `applyWanted` proběhne vždy (bez paměti pro kopii úlohy
  platí nastavení po restartu – stránka to řekne); (d) záznam kanálů
  posune `lastInId` už za běhu jako při přehrání logu (checkpoint pak
  nese stejnou hodnotu); (e) dokumentace: poškozené `meta` + ztráta stavu
  + neplatné hodiny mohou id začít znovu (nový `instance_id`) –
  deduplikovat podle `instance_id` + `event_id` / `id` (`docs/api.md`);
  (f) práh 20 kB přijetí notifikací potvrzen měřením;
  (g) nativní testy `meta` bez bloku stropu a s bajty za souhrny;
  (h) číslo v testu nákladů syntetické.

### 5.9 TLS pro webhook a e-mail (upřesnění a odchylky)
Zvolená varianta B (od 0.7.0):
knihovny frameworku přestavěné (pioarduino hybrid compile, `custom_sdkconfig`
v `platformio.ini`), výstupní buffer 1 kB; včetně šifrovaného e-mailu.
Měření: `docs/testing.md` („TLS memory budget“).
- **Build**: `env:pro` přestaví knihovny frameworku s menším profilem
  mbedTLS: přijímací buffer alokovaný pro každý záznam (dynamic, nejvýš
  16 kB), odesílací 1 kB, certifikát protistrany ani konfigurační data se
  nedrží, bez renegociace, bez DTLS (podmínka dynamických bufferů), méně
  křivek (secp256r1 zůstává kvůli podpisu firmware). Flash 80 MHz jako
  prebuilt knihovny, PSRAM podpora se nestaví (deska ji nemá). Prebuilt
  knihovny (varianta A) TLS na Pro vůbec nezvládly (dva pevné 16,7 kB
  buffery, největší volný blok 30,7 kB) - build bez dynamických bufferů
  se odmítne (`#error` v `HeapGuard.h`).
- **Reprodukovatelnost**: vlastní PlatformIO core v repozitáři
  (`core_dir = .pio-core`, ignorovaný v gitu; hybrid compile přepisuje
  balík knihoven svého core). `scripts/pin_build.py` před buildem knihoven
  připne Python prostředí platformy (`pioarduino==6.2.0`: 6.2.0.post1 z PyPI
  platforma odmítne a vnořený build pak platformu smaže) a verze IDF
  komponent (`scripts/idf/dependencies.lock` = zámek, který vytvořil
  manifest tohoto projektu - jeho manifest_hash, takže se bere beze změny;
  littlefs 1.22.3 jako v prebuilt knihovnách 3.3.12, ostatní komponenty
  vyřešené jednou a zamčené; bez něj by se rozsahy `^1.22.1` vyřešily podle
  registru v den buildu). `scripts/check_wraps.py` ověří, že littlefs je 1.22.3 (verze,
  proti které je zrcadlena `lfs_config` wrapu `lfs_mount`). Obraz nezávisí
  na cestě ani čase: `SOURCE_DATE_EPOCH` = čas commitu (mimo git se musí
  zadat), bez času v deskriptoru, pevné jméno projektu IDF,
  `-ffile-prefix-map` a `CONFIG_APP_REPRODUCIBLE_BUILD`. Důkaz: dva čisté
  klony v různých cestách dají bajtově stejný obraz, offline rebuild
  z archivu (rozbaleného ve stejné cestě) také - `docs/testing.md`,
  README „Building from source“.
- **Režimy** (stejné pro webhook `https://` i SMTP s TLS): `bundle`
  (výchozí; ESP x509 bundle ~200 CA ve flash, kontrola jména, SNI), `ca`
  (nahraný PEM, kořen + nejvýš jeden mezilehlý, ≤ 4 096 B, kontrola a
  parsování při uložení, soubor `/notify-ca-wh.pem` / `/notify-ca-smtp.pem`
  v LittleFS), `pin` (SHA-256 přes celé DER certifikátu serveru - výstup
  `openssl x509 -fingerprint -sha256`, ne SPKI; s dvojtečkami i bez; řetěz,
  jméno ani data se nekontrolují), `insecure` (jen explicitně, viditelně).
  Neúspěšné ověření = neúspěšné doručení s důvodem v `last_error`.
- **Data certifikátů**: mbedTLS frameworku je bez `MBEDTLS_HAVE_TIME_DATE`,
  data kontroluje klient sám (callback ověření, každý certifikát řetězu,
  který poslal server). Data samotné kotvy důvěry (CA z bundle, nahraná CA)
  se nekontrolují - mbedTLS je nekontroluje ani jinak; prošlý kořen
  v bundle je vzácný (bundle se obnovuje s firmware), nahraná CA se
  kontroluje při uložení.
- **URL s IP adresou**: bez SNI (RFC 6066 dovoluje jen DNS jména); v
  ověřených režimech musí certifikát nést adresu jako iPAddress
  subjectAltName (kontroluje callback ověření místo jména).
- **Strop alokací mbedTLS**: vlastní alokátor mbedTLS ve všech buildech
  (`TlsClient::installAllocator`, první věc v `setup()`) odmítne alokaci,
  která by nechala 8bit heap pod strop volajícího (Pro selhal při 5,7 kB
  volna; příliš velký blok odmítne heap sám, dotaz na největší blok u
  každé alokace zpomalil handshake ECDSA o ~20 %) - relace pak skončí
  čistě „TLS: out of memory“. Dva stropy (`HeapGuard::floorFor`):
  - **10 kB** (`MBEDTLS_FLOOR_SESSION`) jen pro úlohu notify, dokud běží
    její relace TLS (vlastník relace se nastaví v `tlsHold`, smaže v
    `tlsDone`): s řetězem 46 malých certifikátů klesl systém přes buffery
    lwIP o ~1,4 kB pod strop - se 7 kB na 6,26 kB, s 9 kB na 7,82 kB;
    10 kB ho drží nad 8 kB. Rezervace relace (`tlsGrowth()`) přičítá v obou
    fázích (před handshakem i po něm) rozdíl 10 240 − 8 000 = 2 240 B, takže
    stránka nebo tělo API přijaté vedle relace ji pod strop nedostane.
    Skutečný rozpočet přijaté relace je `TLS_MIN_FREE` − 10 240 =
    43 760 B (ne celých 46 kB `TLS_PEAK`); největší naměřená potřeba
    42,1 kB (bundle, řetěz Let's Encrypt RSA);
  - **7 kB** (`MBEDTLS_FLOOR`, pod `BASE_RESERVE` 8 kB) pro všechny ostatní:
    hash hesla, kontrola podpisu OTA, WiFi supplicant, DRBG - v navrženém
    pracovním rozsahu (přijetí až po `BASE_RESERVE`) je nic neodmítne.
  Když přesto selže alokace pod 7 kB: kontrola podpisu OTA skončí „signature
  check could not run (low memory - try again later)“ (obraz se odmítne,
  nikdy „invalid signature“); hash hesla při přihlášení i při změně hesla
  (současné heslo) odpoví 503 „Low memory - the password could not be
  checked ...“ s `Retry-After: 5` a **nepočítá se** jako špatné heslo
  (throttle ani zámek; `Web/PasswordCheck.h`); WiFi supplicant selže čistě
  a zkusí znovu. Řetěz ~15 kB (lab, 4 certifikáty
  RSA 4096, 202 jmen) změřen (`tools/tls_lab.py`).
  **Pravidlo hodin**: `bundle` a `ca` čekají na platný čas (NTP) - stav
  „held: waiting for a valid clock“, nic se nepočítá jako chyba, události
  čekají; `pin` a `insecure` hodiny nepotřebují.
- **Hlavičky webhooku** (volitelné, např. `Authorization`): nejvýš 4,
  jméno token RFC 9110 ≤ 32 znaků, hodnota tisknutelné ASCII ≤ 128, vše
  ≤ 256 B (hlavička požadavku má 1 kB: pevné hlavičky s nejdelší URL
  nejvýš 482 B, celkem nejvýš 756 B); vyhrazená jména se odmítnou - přesně
  Host, Content-Length, Content-Type, Content-Encoding, Connection,
  Transfer-Encoding, TE, Trailer, Upgrade, Keep-Alive, Expect, User-Agent,
  Date, Range, X-Signature, X-Timestamp, X-Time-Valid a každé jméno
  začínající Proxy- - stejně jako duplicitní jméno.
  Hodnoty se v UI nezobrazují (prázdné pole = beze změny - jen pro stejné
  jméno a stejného příjemce: po změně jména nebo schématu / hostitele /
  portu URL se musí zadat znovu), nelogují se, nejsou součástí podpisu;
  hlavička s přihlašovacím údajem (Authorization, Cookie, …) s `http://`
  má na stránce zvláštní varování. Buffer hlavičky požadavku je na heapu
  jen po dobu odeslání (vymazaný).
- **SMTP**: `starttls` (výchozí, 587: EHLO, STARTTLS, 220, handshake na
  stejném spojení, EHLO znovu - platí schopnosti po TLS), `smtps` (465, TLS
  od prvního bajtu), `plain` (jen interní relay, varování). Když server
  STARTTLS nenabídne nebo odmítne, pokus selže a opakuje se s backoffem -
  nikdy nepokračuje bez TLS. Bajty, které server pošle za odpovědí 220 před
  handshakem, jsou chyba protokolu (injekce, RFC 3207 §5). AUTH bez TLS jen
  s nastavením „Allow AUTH without TLS“ (výchozí vypnuto).
- **`/notify.bin` verze 2**: k polím verze 1 TLS nastavení obou kanálů,
  hlavičky, zabezpečení SMTP, příznak AUTH bez TLS. Verze 1 (0.5.0 /
  0.6.0) se přečte a převede: SMTP `plain`, AUTH bez TLS zapnuto, jen když
  bylo nastavené jméno uživatele (fungující nastavení tedy funguje dál);
  webhook `http://` beze změny. Zapíše se při dalším uložení. Downgrade na
  0.6.0: ta verzi 2 vezme jako poškozenou - kanály vypne a soubor nechá jako
  `/notify.bin.corrupt`; 0.7.0 ho po návratu vezme zpět, jen když
  `/notify.bin` chybí a `.corrupt` se dekóduje (soubory CA zůstávají).
  Když se `/notify.bin` načte a vedle je dekódovatelný `.corrupt`, ten se
  smaže (překonaná kopie se starými tajemstvími); nedekódovatelný zůstává
  jako doklad. Záložní cesta uložení (smazat a přejmenovat) maže nejdřív
  `.corrupt`, aby ho boot v té chvíli nevzal zpět.
- **Soubor CA**: zapisuje se tmp + přejmenování (bez smazání předem);
  délka se bere ze souboru (`caLen` jen říká, že CA je uložená) a obsah se
  při každém použití znovu zkontroluje - nesoulad = chyba (fail closed).
- **Paměť**: přijetí TLS `TLS_PEAK` 46 kB (+ rezerva 8 kB; největší změřený
  případ 42,1 kB = bundle s řetězem Let's Encrypt RSA, + ~4 kB na druhý
  certifikát souboru CA a rozptyl), blok ≥ 16,7 kB. Běžící relace rezervuje
  zbývající růst (`HeapGuard::tlsGrowth`) ve všech přijetích; stránka Status
  je výjimkou (rozhodnuto měřením), přihlášení přijetím
  neprochází. Stack úlohy `notify` 7,5 kB (HTTPS nejvýš 5,8 kB).
- Status: řádek kanálu s transportem a ověřením, alarm „insecure“; API
  `/status` pole `transport` a `tls_verify`, alarm `notify.tls_insecure`.

## 6. Bezpečnost

### 6.1 Transport (rozhodnutí v1)
- API i UI jen HTTP na Ethernetu.
- Dokumentovaný požadavek nasazení: izolovaná VLAN nebo TLS reverse proxy.
- WiFi je ve výchozím stavu vypnutá a na SoftAP je API zakázané.
- Recovery AP (§2) je ve výchozím stavu vypnutý. Zapnutý běží 5 min po startu
  (s připojeným klientem nejvýš 30 min), WPA2 s náhodným heslem ze stránky
  System; po tu dobu WiFi driver drží ~36 kB RAM a TLS webhook (M5) čeká.
- HTTPS server na bráně v1 **není** (TLS ~52 kB + klient webhooku by se do RAM
  nevešly zároveň). Případně v2 po měření.
- Odchozí TLS (0.7.0, §5.9): webhook `https://` a SMTP STARTTLS / SMTPS,
  ověřené (bundle / vlastní CA / pin), insecure jen explicitně; jedna
  relace naráz v úloze `notify`.

- Tajemství (tokeny sessions, soli hesel, heslo recovery AP, později API tokeny
  a secret webhooku) jen z CTR-DRBG seedovaného při bootu z bootloaderového
  zdroje entropie (před startem WiFi, `Security/SecureRandom.h`); s běžícím
  WiFi rádiem se občas přimíchá `esp_random()`.

### 6.2 Data
- Texty SMS nikdy v `LogRing`, čísla maskovaná (`+420******123`).
- Retence podle stáří. Factory reset maže i zprávy.
- Web UI HTML-escapuje vše (příchozí SMS je injekční vektor).

### 6.3 Ochrana nákladů (deny-by-default)
- Povolené předvolby výchozí `+420`. Premium a krátká čísla blokovaná, dokud je
  admin explicitně nepovolí.
  - Pod +420 **allow-list** – projde jen 9místné národní
    číslo začínající 2–5 (geografická) nebo 6–7 (mobilní a běžná
    negeografická). Vše ostatní (0xx, 1xx, 8xx, 9xx včetně 90x, 910, 95x,
    97x, 976, krátká a neúplná čísla) se odmítne, dokud ho admin nepovolí
    výjimkou. 910 (VoIP) je blokované také: SMS na něj firma běžně
    nepotřebuje a výjimka ho otevře. Blokovaná jsou i 700 (osobní čísla –
    přesměrování kamkoli, případně za zvláštní sazbu).
  - Pod jinou povolenou předvolbou se kontroluje jen délka – **žádná
    ochrana proti premium číslům**; stránka API a `docs/api.md` to říkají.
- Globální a per-klíč hodinový/denní limit. Čítače jsou ve stavovém logu
  a checkpointu (žádný samostatný zápis), viz 4.5.
  - Počítají se části odeslané **i s neznámým výsledkem** (`unknown`: mohla
    být odeslána a zaúčtována) + části ještě ve frontě.
  - Bez platného času se čítače nepřetáčejí: limity zůstanou „zamrzlé“
    (429), dokud nebude čas platný; stránka Status na to upozorní.
  - Nový klíč ve slotu (i revokace) vynuluje čítače slotu
    (`MessageStore::resetKeyCost`, uloženo checkpointem); zprávy
    revokovaného klíče, které ještě čekají ve frontě, se slotu počítají dál.

### 6.4 Úprava hardening patche
- Patch AsyncWebServeru dnes všechno bez cookie bere jako „pre-login“
  (`MAX_FORM_BODY` 4 kB).
- Rozhodnutí: body API se drží **≤ 4 kB z návrhu**. Max text 10 částí UCS-2 =
  670 znaků; GSM-7 = 1 530 septetů, v UTF-8 ≤ ~3 kB. V JSON se doporučí UTF-8,
  ne `\u` escape. Ukládají se zakódovaná data (≤ 1.4 kB), ne text.
  Ack má max 50 id.
- Patch se upraví tak, aby `/api/v1/*` s `Authorization: Bearer` dostal stejné
  limity jako přihlášená session (ověření tokenu před čtením těla).
- JSON se parsuje ve StoreTask: jeden statický `StaticJsonDocument` (6 kB),
  zero-copy nad bufferem jobu (`deserializeJson(doc, (char*)buf)`).

### 6.5 OTA
- Podpis vlastním klíčem; žádný expLORA manifest.
- Validace nového firmware (rollback bootloaderu): platný je po 120 s
  běžného provozu (web server běží, liveness v pořádku; každý výpadek
  zdraví počítá znovu). Bootloader při každém resetu obrazu, který ještě
  není označen jako platný, ho označí ABORTED a startuje předchozí
  (otadata PENDING_VERIFY → ABORTED), takže „nechat čekat přes restart“
  neexistuje: restart buď počká, nebo vrátí předchozí firmware. Restart
  nikdy nevaliduje (dřív restart z webu / sériové konzole / heap watch
  obraz nejdřív označil za platný, a nezdravý obraz se tak už nikdy
  nevrátil). Restart vyžádaný z webu nebo `reset-network` počká na
  validaci, nejvýš 180 s od první žádosti (`GatewayImage::restartGate`;
  další žádost během čekání čas ani důvod nemění, `RestartRequest`); obraz,
  který do té doby neprojde (nebo jehož označení selhalo), se restartuje
  nevalidovaný a bootloader ho vrátí. Automatické restarty kvůli zdraví
  (heap watch, liveness watchdog) nečekají a nevalidují. Během validace se
  nepřijímá nový upload (to bylo už dřív) ani potvrzení obrazu (nové;
  jinak by se instalovalo přes nevalidovaný obraz). Selhalo-li označení
  obrazu za platný (5 pokusů), restart ho vrátí hned a texty to říkají.
- Podepsaný obraz nižší verze (downgrade) se instaluje jen s potvrzením
  admina, i při „Signed images only“ (ten odmítá jen nepodepsané a
  neznámé klíče).

## 7. Paměť (8bit heap, `HeapGuard::usable()`)
Všechny tabulky jsou staticky alokované (žádná fragmentace).

| Položka | kB |
|---|---|
| index outboxu 150 × 64 B (stav částí; data na flash) | 9.6 |
| tabulka reportů 384 × 24 B | 9.2 |
| idempotence 500 × 12 B | 6 |
| dedup 256 × 8 B | 2 |
| bitmapa ack | 4 |
| souhrny segmentů 128 × 16 B | 2 |
| index `reasm` 64 × 16 B + `whq` 256 × 12 B | 4 |
| pool čtecích jobů 4 × 64 B | 0.3 |
| pool jobů 2 × 4.2 kB | 8.4 |
| JSON dokument | 6 |
| render buffer API | 8 |
| tělo webhooku | 4 |
| modem: statické buffery (řádek, PDU, hex, tabulka viděných 200 × 8 B) – **M2 změřeno** | 3.7 (plán 2.5) |
| modem: UART ovladač (RX ring 2 kB, fronta 64 událostí) – **M2 změřeno** | 4.8 (plán 0) |
| ostatní statické RAM přidané v M2 (knihovny, ovladač) | 1.4 (plán 0) |
| stacky: ModemTask 4 kB (task celkem 5.0 kB, **M2 změřeno**) + StoreTask 8 + WebhookTask 10 | 23 (plán 22) |
| **celkem nové struktury** | **~96.4** (plán ~87) |

Tabulka je plán návrhu (řádky modemu změřené); skutečné velikosti jsou
v kódu (`src/Store/Limits.h`, `src/Hardware/HeapGuard.h`).

Stav 1.0.0 (release build, změřeno na desce):
- statická RAM 120 368 B, flash (aplikace) 1 593 196 B;
- volná 8bit halda v klidu ~75 kB, největší blok ~70 kB (10 min po startu,
  recovery AP neběží);
- relace TLS (webhook nebo SMTP, jedna naráz) zabere nejvýš ~46 kB
  (`TLS_PEAK`) a začne jen při ≥ 54 kB volné haldy (`TLS_MIN_FREE`);
  dokud běží access point (WiFi driver ~30 kB), upozornění čekají;
- přijetí (`HeapGuard::admit`) chrání stránky, těla API a čtecí stránky
  před vyčerpáním haldy (odpověď 503 s `Retry-After`); low-water haldy
  v zátěžových testech zůstal nad 8 kB (`docs/testing.md`);
- nepoužívané funkce frameworku se nesestavují (`custom_sdkconfig`: PPP,
  IPv4 NAPT, Bluetooth); IPv6 zůstává – knihovny frameworku (esp-modbus,
  `lwipopts.h`) se bez něj nepřeloží;
- velikosti tabulek (outbox 150, reporty 384, idempotence 500) jsou na
  jednom místě (`src/Store/Limits.h`); pool zápisových jobů je
  zmenšený na 2 (`WRITE_SLOTS`, záložní krok 1); další možné úspory, kdyby
  paměť nestačila: outbox 100, tabulka reportů 256, idempotence 250
  (`Limits.h`), RX ring modemu 1 kB;
- tělo requestu API (≤ 4 kB) je na heapu jen od začátku příjmu do konce
  jobu a zápisový job převezme jeho alokaci (žádná druhá kopie 4 kB);
- JSON těla API se parsuje ve sdíleném render bufferu (8 kB) StoreTask
  (parsování a renderování se nepřekrývají), vlastní dokument nemá;
- buffer těla notifikací (4 kB) se alokuje jen na průchod úlohy `notify`,
  který něco posílá;
- access point (WiFi driver ~30 kB) zpřísní přijetí API o `AP_RESERVE`
  (10 kB navíc u těla requestu a kopie čtecí stránky); admin stránky
  beze změny.

## 8. Stav
Verze 1.0.0. Co bylo ověřeno a jak (nativní testy, zátěž, výpadky
napájení, vícedenní soak, obnova Ethernetu, paměť TLS, reprodukovatelný
build): `docs/testing.md`.
