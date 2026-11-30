# AgentOS — technická dokumentace

[Zpět na README](README.md) · [Technické zadání](ZADANI.md) · [Plán implementace](PLAN_IMPLEMENTACE.md) · [Pravidla vývoje](AGENTS.md)

Příručka popisuje sestavení, rozhraní současného systému a reprodukci důkazů. Nenahrazuje zadání, plán ani závazná pravidla. Uvedené technické limity popisují současnou implementaci, nikoli konečná omezení architektury.

## Stav a hranice použitelnosti

Při reorganizaci dokumentace (30. 11. 2026) byl výchozí zdrojovou revizí [6ababc22](https://github.com/filipbcz/AgentOS/commit/6ababc22e988bf0d36552a12e921eb2229f201cc) na větvi `dev/stage4-nvme` ([draft PR #2](https://github.com/filipbcz/AgentOS/pull/2)). Na této revizi prošly čtyři z pěti průběžných bran: [Host checks](https://github.com/filipbcz/AgentOS/actions/runs/46495556836), [ordinary SMP 4/8](https://github.com/filipbcz/AgentOS/actions/runs/46495556984), [sustained SMP 4/8](https://github.com/filipbcz/AgentOS/actions/runs/46495556990) a [absent ACPI timers](https://github.com/filipbcz/AgentOS/actions/runs/46495557132). [Standardní QEMU Secure Boot smoke](https://github.com/filipbcz/AgentOS/actions/runs/46495556875) selhal v oddělené službě `test`: na 1 CPU skončila migrace stavem 174, na 2 CPU již pipe zkouška stavem 78. Předchozí [c9f88455](https://github.com/filipbcz/AgentOS/commit/c9f88455ee62ee02e2a6aa4da27b399d59299172) měla všech pět bran úspěšných, včetně ochrany procesů a supervisoru pod službou `test`. Tento časově určený stav není živým přehledem budoucích revizí; další postup a stav přejímky určuje [PLAN_IMPLEMENTACE.md](PLAN_IMPLEMENTACE.md).

| Oblast | Co je k dispozici |
| --- | --- |
| Start a terminál | UEFI, podepsaný obraz, shell, volitelný legacy UART, PS/2/GOP |
| Procesy | ELF ABI v2, privátní adresní prostory, COW, demand paging, čekání na potomky, IPC a SMP |
| Služby | PID 1, `core`, `shell`, deklarativní volitelná služba s ruční aktivací |
| Zařízení | Izolované vývojové profily AHCI, NVMe, VirtIO-net a xHCI; nikoli dokončené obecné runtime ovladače |
| Cílové platformy | VirtualBox a fyzický HP ProBook 460 G11; jejich přejímka pro tuto revizi není doložena jako dokončená |

Instalace na interní NVMe, šifrovaný datový svazek, přihlášení, systémové rozhraní pro AI agenty, Linux ABI a A/B aktualizace jsou cíle podle [zadání](ZADANI.md), ne současná nabídka funkcí.

<a name="prostredi-a-sestaveni"></a>

## Prostředí a sestavení

Příkazy spouštějte z kořene čistého Git checkoutu požadované revize. Vývoj na pracovní větvi a reprodukce historického commitu mají odlišný účel. Sestavovací prostředí je Ubuntu 24.04, případně WSL distribuce `Ubuntu-24.04` na Windows.

### Nástroje a běžný obraz

Přesné verze pěti sestavovacích balíků určuje [scripts/toolchain.lock](scripts/toolchain.lock). `build.sh` porovnává instalované verze přes `dpkg-query` a při neshodě skončí. Závislosti odpovídající současnému [QEMU workflow](.github/workflows/qemu-smoke.yml):

```bash
sudo apt-get update
sudo apt-get install -y --no-install-recommends \
    binutils cpio gcc-13 gnu-efi rustc python3 openssl \
    sbsigntool efitools gdisk mtools
bash scripts/check-build.sh
bash scripts/build.sh
```

Git musí být dostupný. Instalace balíků bez explicitních verzí nezaručuje shodu s lockem. Pokud připnuté verze chybí, použijte odpovídající prostředí; nepřepisujte lock ani neobcházejte kontrolu. Pro QEMU přidejte:

```bash
sudo apt-get install -y --no-install-recommends \
    qemu-system-x86 ovmf python3-virt-firmware
```

Scénáře bez ACPI časovačů mohou vyžadovat také `gdb` a konkrétní akcelerátor podle [clock-bootstrap workflow](.github/workflows/qemu-clock-bootstrap.yml).

Ve Windows (PowerShell):

```powershell
wsl -d Ubuntu-24.04 -- bash scripts/check-build.sh
wsl -d Ubuntu-24.04 -- bash scripts/build.sh
```

[scripts/check-build.sh](scripts/check-build.sh) provádí Rust/C host testy, negativní testy ověřovačů, překlad/linkování jádra a nativních ELF a kontrolu jejich ABI. Výstupy jsou v `build/check/`. Proměnné `RUSTC`, `CC`, `LD` a `PYTHON` vybírají spustitelné soubory; v CI se používá `RUSTC=/usr/bin/rustc` a `CC=/usr/bin/gcc-13`. Skript nic nestahuje a nevytváří podepsaný EFI obraz.

[scripts/build.sh](scripts/build.sh) sestaví GNU-EFI loader, Rustové jádro a deterministický newc initramfs, vloží payloady do EFI a ověří podpis. Bez přepínačů vytváří běžný obraz.

| Výstup | Účel |
| --- | --- |
| `build/agentos.efi` | Podepsaný vývojový UEFI obraz |
| `build/agentos.unsigned.efi` | Nepodepsaná verze pro porovnání reprodukovatelnosti SHA-256 |
| `build/kernel.elf`, `build/initramfs.cpio` | Skutečné vložené payloady |
| `build/db.cer`, `build/db.esl` | Veřejný testovací certifikát a EFI signature list |
| `build/build-provenance.json` | Hash artefaktů, profil, commit, čistota stromu a toolchain |

První sestavení vytvoří místní testovací klíč v `~/.local/share/agentos/stage1-test-keys` (při nastaveném `XDG_DATA_HOME` pod tímto adresářem). Soukromý `db.key` nepatří do Git ani ke sdíleným artefaktům. Certifikát je určen izolovaným VM; nepřidávejte jej do produkčního firmware. Provenance je kontrolovatelný záznam sestavení, nikoli nezávislá kryptografická atestace.

Kontrola aktuálního sestavení proti Git revizi:

```bash
python3 scripts/verify-vm-evidence.py --root . --commit "$(git rev-parse HEAD)"
```

### Běžné potíže

| Příznak | Kontrola a náprava |
| --- | --- |
| Bash `set: pipefail` / `invalid option name` | Zkontrolujte LF v shell skriptech a locku (viz níže). |
| `Missing pinned build package` nebo neshoda verze | Zkontrolujte [toolchain.lock](scripts/toolchain.lock) a dostupnost přesné verze. |
| `Signed image is stale` nebo chybí clean-tree provenance | Zkontrolujte `git status` a revizi; znovu sestavte v čistém checkoutu bez přepínačů. Nemažte cizí změny. |
| `Kernel marker missing`, timeout nebo černá obrazovka | Prohlédněte COM1 log, snímek firmware/GOP, konfiguraci VM a hash obrazu. Timeout sám nerozlišuje chybu EFI, jádra a sériového spojení. |
| Odmítnutý podpis | Zkontrolujte certifikát, EFI variantu a důvěru v izolované VM; nevypínejte ověřování kvůli úspěchu testu. |

Textové soubory mají LF podle [.gitattributes](.gitattributes), také ve Windows. Starý checkout může obsahovat CRLF i po pullu. Po kontrole vlastních změn lze jednorázově opravit konce řádků a uložit UTF-8 bez BOM:

```powershell
$pUtf8 = [System.Text.UTF8Encoding]::new($false)
Get-ChildItem .\scripts\*.sh, .\scripts\toolchain.lock | ForEach-Object {
    $pText = [System.IO.File]::ReadAllText($_.FullName)
    [System.IO.File]::WriteAllText($_.FullName, $pText.Replace("`r`n", "`n"), $pUtf8)
}
git ls-files --eol -- 'scripts/*.sh' scripts/toolchain.lock
```

Očekávejte `i/lf` a `w/lf`. Před přejímkou musí být pracovní strom opět čistý. Nevyužívejte starý obraz po změně zdrojů.

<a name="bezny-beh-v-qemu"></a>

## Běžný běh v QEMU

QEMU je doplňkové vývojové prostředí. [qemu-smoke.py](scripts/qemu-smoke.py) ověřuje aktuální podepsaný obraz, připraví izolované OVMF Secure Boot proměnné a testovací ESP. `--session` provede skutečnou automatizovanou interaktivní relaci, nikoli trvale otevřenou konzoli. Po běžném sestavení:

```bash
python3 scripts/qemu-smoke.py --cpus 1 --session \
    --ovmf-code /usr/share/OVMF/OVMF_CODE_4M.secboot.fd \
    --ovmf-vars /usr/share/OVMF/OVMF_VARS_4M.fd --timeout 720
```

Na 2 CPU použijte `--cpus 2`. Běžný SMP profil `--basic-smp-cpus 4` nebo `8` nahrazuje `--cpus` a vyžaduje `--session`. Cesty k OVMF odpovídají Ubuntu 24.04 workflow. V `build/check/qemu-cpu*` najdete log, vstupy a snímky podle scénáře, `smoke.json` při úspěchu a diagnostiku při selhání. Důkaz platí pro konkrétní obraz, konfiguraci a commit.

[qemu-console-no-uart.py](scripts/qemu-console-no-uart.py) používá stejný běžný podepsaný obraz; s `--cpus 1` nebo `2` a stejnými `--ovmf-code`/`--ovmf-vars` ověřuje PS/2/GOP bez legacy UARTu. [qemu-no-acpi-timers.py](scripts/qemu-no-acpi-timers.py) má explicitní profily `chain`, `hidden`, `disabled`, `deferred` a režimy TCG/KVM. Pro přesnou reprodukci použijte příkaz a prostředí z [clock-bootstrap workflow](.github/workflows/qemu-clock-bootstrap.yml).

<a name="virtualbox"></a>

## VirtualBox

[test-vbox.ps1](scripts/test-vbox.ps1) je cílový VM harness pro Oracle VirtualBox 7.1.12 ve Windows. Vyžaduje Windows PowerShell nebo PowerShell 7, WSL a Python 3 dostupný ve Windows příkazem `python`. Vytvoří novou izolovanou VM s EFI64, 256 MiB RAM, 1 nebo 2 vCPU, VMSVGA, AHCI, I/O APIC, HPET a vlastní EFI databází důvěry. Po běžném podepsaném buildu:

```powershell
.\scripts\test-vbox.ps1 -Cpus 1 -Shell
.\scripts\test-vbox.ps1 -Cpus 2 -Shell -Keyboard -LogLevel info -LogOutput serial
```

Jde o dostupné postupy harnessu, nikoli tvrzení, že na nové revizi projdou. Harness stále požaduje některé historické bootovací markery a starší přejímací protokoly. Při oddělování zkoušek v milníku 3.2 se jejich absence nesmí automaticky zaměnit za prokázanou chybu běžného OS. VirtualBox a fyzický HP zůstávají otevřenou přejímkou podle [plánu](PLAN_IMPLEMENTACE.md).

### Dosavadní matice etapy 3

[accept-stage3.ps1](scripts/accept-stage3.ps1) sestaví výchozí obraz a spustí 13 historicky zavedených profilů: pět kombinací logování, COM1 a PS/2 na každé z 1/2 CPU, dále tři samostatné změny loaderu, jádra a initramfs pro ověření odmítnutí podpisu. Spouštějte při přejímce vhodné revize, ne jako součást každého běžného sestavení:

```powershell
.\scripts\accept-stage3.ps1
python scripts/verify-stage3-suite.py --root . --manifest build/runs/stage3-acceptance.json
```

`-SkipBuild` je jen pro tentýž ověřitelně čistý commit a odpovídající obraz. Úspěch celé matice znamená `STAGE3_VM_MATRIX_PASSED` až po nezávislém ověření. Pro samostatný negativní profil lze použít `.\scripts\test-vbox.ps1 -Case kernel`; musí být doloženo skutečné odmítnutí firmwarem, nikoli pouhý timeout.

Běh uchovává v `build/runs/` konfiguraci, hashe, `acceptance.json`, `serial-com1.log`, u interaktivních relací `com1-input.bin` a screenshoty. Název `serial-com1.log` obchází rezervovaný Windows název `COM1` i s příponou. Při selhání se harness pokusí pořídit `failure.png` před vypnutím VM. Chybějící COM1 log při selhání firmware sám neprokazuje příčinu. Vstup se řídí skutečným echem každého bajtu a dokončením asynchronního výpisu, ne jen pevnou prodlevou. Klávesnicový test musí doložit skutečnou vykreslenou odpověď, ne pouhou změnu pixelu.

```powershell
python scripts/verify-vm-evidence.py --root . --run-dir CESTA_K_BEHU
```

[verify-vm-evidence.py](scripts/verify-vm-evidence.py) podporuje pro historické doklady `--legacy-traces` a `--historical-boot-oom`. Tyto režimy nejsou náhradou aktuální přejímky; volbu přizpůsobte původnímu kontraktu důkazu.

## Architektura jádra, paměť a čas

- [UEFI loader](boot/loader.c) validuje ELF a paměťovou mapu, vybírá GOP, předává framebuffer, initramfs a finální mapu paměti a opouští Boot Services. [Jádro](kernel/main.rs) v Rustu `no_std` zavádí vlastní čtyřúrovňové stránkování, GDT/IDT/TSS a alokátor fyzických rámců.
- [Stránkování](kernel/paging.rs) odděluje RX kód, RO/NX konstanty a RW/NX data; nulová stránka a guardy nejsou mapované. [Kernelové zásobníky](kernel/stack.rs) používají 16 KiB s ochrannou stránkou na obou stranách. [Alokátor rámců](kernel/frames.rs) podporuje adresní limit a souvislé zarovnané oblasti s explicitním vlastnictvím. Bootstrap CR3 využívá rámec pod 4 GiB; DMA respektuje skutečné adresní schopnosti zařízení.
- [Procesy](kernel/process.rs) mají privátní CR3 a lazy ELF/VMA rezervace; do 64 oblastí včetně čtyřstránkového uživatelského zásobníku. Stránky vznikají při oprávněném přístupu z initramfs nebo nulováním BSS. ELF `NOBITS` nezvětšuje soubor o rezervaci. `fork` sdílí stránky přes COW; zápis je oddělí. Kopírování při syscallu validuje celý rozsah a při chybě nemění přenášený obsah, offset ani frontu. Částečně připravené stránky mohou zůstat rezidentní; nedokončené jednotlivé mapování vrátí nově získané tabulky.
- [ACPI](kernel/acpi.rs), [topologie](kernel/cpu_topology.rs) a [SMP](kernel/smp.rs) určují skutečné CPU, APIC ID a IRQ routing. [Plánovač](kernel/scheduler.rs) používá preemptivní round robin s CPU-local frontami, nyní osm běžných procesových slotů na CPU a zvláštní owner-local kernelovou obsluhu. Při rozdílu runnable zátěže přesouvá již běžící uložený kontext na méně zatížený CPU s volným slotem. PID, rodič, CR3, fd, COW a stack zůstávají zachovány.
- [Registr životního cyklu](kernel/lifecycle.rs) odděluje rodičovství a reaper od fronty CPU. Vzdálené ukončení požádá vlastníka o provedení; skutečné uvolnění následuje až po opuštění adresního prostoru a stacku. Zámky CPU front mají pevné pořadí; společný frame/resource gate a TTY mají vlastní pořadí. Události IPC, rour a ukončení probouzejí čekající úlohy přes IPI. Konzolový výstup probíhá po zkopírování bajtů mimo frame gate.
- [Systémový čas](kernel/system_clock.rs) poskytuje společnou monotónní boot epochu. [Referenční časovače](kernel/reference_clock.rs) a kvalifikace TSC umožňují využít HPET, ACPI PM nebo kvalifikovaný invariantní TSC. Při absenci ACPI referencí využívá bootstrap jednorázovou PIT kalibraci; PIT není průběžný nezávislý zdroj této cesty. [LAPIC](kernel/local_apic.rs) používá jednorázové termíny plánování. Bez kvalifikované reference nesmí vzniknout smyšlený čas. Starý požadavek na povinný 64bitový HPET již nepopisuje aktuální bootstrap.
- Zůstává technický dluh některých bootovacích přejímacích částí a historických ELF. Jejich odstraňování řídí milník 3.2 v plánu. Sdílené vícevláknové uživatelské adresní prostory nejsou současnou funkcí.

## Uživatelský prostor a nativní ABI v2

Autoritou pro čísla syscallů, velikosti struktur, flags a errno je [user/abi.h](user/abi.h), pro linkování [user/user.ld](user/user.ld). Nativní program je statický ELF64 `ET_EXEC` pro x86-64 v CPL3 s právě jednou `PT_NOTE` vlastníka `AgentOS\0`, typem 1 a descriptor `{u32 version=2, u32 flags=0}`. Starý ABI v1 a neoznačený ELF jsou odmítnuty `ENOEXEC`; Linux ABI zatím není podporováno. Segmenty mají nepřekrývající se stránky v rozsahu `[0x8000000000, 0x10000000000)`. Build kontroluje skutečný ELF pomocí [verify-user-abi.py](scripts/verify-user-abi.py).

Instrukce `syscall` přijímá číslo v RAX, argumenty v RDI/RSI/RDX. Výsledek je v RAX (nebo záporné errno); RCX a R11 se přepisují.

| Čísla | Volání v pořadí |
| --- | --- |
| `0x10001`–`0x10006` | `getpid`, `write`, `exit`, `spawn`, `try_wait`, `yield` |
| `0x10007`–`0x1000b` | `open`, `read`, `close`, `pipe`, `dup2` |
| `0x1000c`–`0x1000e` | `ipc_pair`, `ipc_send`, `ipc_recv` |
| `0x1000f`–`0x10013` | `kill`, `monotonic_ms`, `wait_child_until`, `sleep_until`, `child_after` |
| `0x10014`–`0x10017` | `fork`, `ipc_try_recv`, `boot_pause`, `wait_events_until` |
| `0x10018`–`0x1001b` | `timer_stats`, `ipc_try_send`, `vm_stats`, `sched_stats` |
| `0x1001c`, `0x1001d` | `wait_child`, `spawn_flags` |

`spawn` zachovává původní ABI s délkou cesty 1–64 B a dědí všechna fd. `spawn_flags` přijímá 1–128 B; `SPAWN_STDIO_ONLY` zdědí právě fd 0–2 včetně zavřeného stavu. `SPAWN_LIFETIME_SCOPE` vytvoří skupinu svázanou s životností vedoucího procesu; fork/spawn dědí scope i po adopci, vnořené scope nejsou povoleny. Ukončení vedoucího ukončí skupinu; jeho skutečný status je dostupný až po uvolnění zbývajících členů. Běžné rodičovství a adopce zůstávají zachovány.

`kill` potvrzuje přijetí požadavku (0), nebo že potomek již skončil (1); nejde o kolekci. `try_wait` vrací −11 u běžícího potomka a −10 u nepřítomného/cizího/již převzatého. `wait_child_until` používá absolutní lhůtu, `wait_child` čeká bez časovače. Skutečný status je 137 při nuceném ukončení nebo přirozený exit, který požadavek předběhl.

### Diagnostika, VFS, roury a IPC

- `timer_stats(buffer,32,0)`: čtyři little-endian u64, verze 2, společný čas od bootu v ms, agregovaný timer IRQ a idle IRQ. Čas není UTC.
- `sched_stats(buffer,64,0)`: osm u64, verze 1, APIC ID, počet CPU, migrace procesu/celku, vzdálené IPI notifikace, PID a PPID. Notifikace nejsou počet probuzených procesů.
- `vm_stats(buffer,64,0)`: osm u64, verze 1, rezervované/rezidentní stránky, tabulky, metadata a demand/COW počítadla. Před snímkem se připraví výstupní buffer; sdílená stránka se počítá v každém adresním prostoru, nejde o součet fyzické RAM.

Čtení počítadla nenuluje. Chybná velikost/flags vrací −22, neplatný buffer −14 a nedostatek rámců −12 podle konkrétního kontraktu.

[VFS](kernel/vfs.rs) čte podepsaný initramfs pouze ke čtení a vyhodnocuje `.` a `..`. Proces má 32 fd; zděděné/duplikované fd sdílejí objekt a offset. [Roury a deskriptory](kernel/files.rs) podporují 1024B kapacitu roury, atomické zápisy do této délky, blokování na prázdném/plném bufferu, EOF a EPIPE. `write` může vrátit kladný částečný zápis; volající musí respektovat vrácený počet bajtů (viz [write_all.h](user/write_all.h)).

[IPC](kernel/ipc.rs) má v každém směru jednu schránku pro 1–1024 B. Jádro připojuje autentizovanou 16B identitu odesílatele `struct ipc_peer` (u64 PID, dvě u32 UID/GID). Kapacita a návrat `ipc_recv` nezahrnují hlavičku:

```c
struct {
    struct ipc_peer sender;
    unsigned char data[IPC_MAX_MESSAGE];
} message;
long received = os_call(SYS_IPC_RECV, fd, (long)&message, sizeof(message.data));
```

Krátký nebo neplatný buffer zprávu nespotřebuje. Zařazená zpráva je čitelná i po uzavření odesílatele, poté EOF. Chyby zahrnují EBADF (−9), EFAULT (−14), EPIPE (−32), ENOTSOCK (−88), EMSGSIZE (−90) a EAGAIN (−11). Přesné podmínky blokování určuje ABI.

## PID 1 a služby

Původní BSP PID 1 po bootstrap handoffu pokračuje jako [správce služeb](user/service_manager.c) ve stejném adresním prostoru. Přebírá ukončené a adoptované potomky a zajišťuje řízené ukončení relace. [SVC2](user/service_protocol.h) používá autentizované IPC a validované jméno služby.

Registr má povinné `core` (ELF `/svc_alive`) a `shell` a jeden volitelný slot. [service_config.h](user/service_config.h) definuje validovaný soubor `/service.conf` v podepsaném initramfs (ASCII/LF, do 256 B, pevně seřazené položky, jméno a absolutní cesta bez argumentů). Chybějící konfigurace znamená `UNAVAILABLE`, platná začíná `STOPPED` bez autostartu. Vadná konfigurace se odmítne; neexistuje fallback na testovací službu.

READY má omezenou lhůtu (5 s), správce ověřuje identitu skutečného potomka. START/RESTART potvrzuje vytvoření dítěte (`starting`), ne jeho pozdější READY. Rezidentní služba má nejvýše tři pokusy, prodlevy od 40 ms a obnovu rozpočtu po 5 s souvislého běhu nebo ručním zásahu. Jednorázová služba `mode=oneshot` má limit 1, po řádném dokončení `COMPLETED` a skutečný návratový stav; sama se znovu nespouští. Správce vyhodnocuje životní cyklus, nikoli jednotlivé testovací výsledky. Spravované workery využívají lifetime scope, shell zůstává běžným launcherem s adopcí k PID 1. STOP/RESTART nesmí předběhnout kolekci a úklid skupiny. `flaky` s úmyslným stavem 42 je jen v odděleném staged obrazu a vyžaduje ruční aktivaci.

## TTY, shell, klávesnice a logování

[TTY](kernel/tty.rs) propojuje kanonický vstup/výstup z COM1 a PS/2/GOP. Legacy UART je volitelný, typicky 115200 baudů, 8N1; IRQ routing vychází z hardware/ACPI. [PS/2](kernel/ps2.rs) má konečné timeouty, ověřuje ACK a konfiguraci 8042, používá překlad Set 2 → Set 1. [Dekodér](kernel/keyboard.rs) rozlišuje vícebajtové prefixy, používá US ASCII. [GOP konzole](kernel/fb_console.rs) vykresluje text a scrolluje; chybějící UART nesmí zablokovat místní konzoli. Chybějící vstup je diagnostikován bez nekonečného restartu shellu.

[shell.c](user/shell.c) nabízí:

| Příkaz | Chování |
| --- | --- |
| `help`, `pid` | Nápověda a PID shellu |
| `echo TEXT` | Výstup textu |
| `cat PATH` | Čtení initramfs, např. `cat /etc/os-release` (identifikace systému) |
| `run PATH` | Nativní ELF, zdědí jen stdio, čeká na skutečný exit |
| `services` | Stav registru a počty pokusů |
| `service status NAME` | Stav služby a poslední výsledek |
| `service start NAME`, `service stop NAME`, `service restart NAME` | Správa se závislostmi |
| `idle` | Pětisekundové měření timer/idle IRQ |
| `exit` | Ukončení shellu, služeb a PID 1 |

Kanonický řádek má nejvýše 255 znaků a frontu čtyři dokončené záznamy. CR/LF odešle řádek, CRLF je jeden Enter; Backspace/Delete opravuje, Tab vloží mezeru, Ctrl-D na prázdném řádku vrátí jednorázové EOF. Přetečení nebo poškozený vstup vrátí EOVERFLOW a zahodí zbytek řádku. EFAULT zachová platný vstup. LF se převádí na CRLF bez zdvojení existujícího CR. Shell zatím nemá argumenty pro `run`, uvozovky, job control, syntaxi rour, trvalé přesměrování ani přihlášení.

UEFI loader čte `EFI/BOOT/BOOT.LOG` jako jeden řádek bez BOM: `<quiet|info|debug> [serial|screen|both|none]`. Chybějící/neplatný soubor volí `info both`; příklad `debug serial`. [Log policy](kernel/log_policy.rs) řídí filtr ERROR/INFO/DEBUG událostí; [logger](kernel/logger.rs) chrání omezenou interní historii při SMP/IRQ. Přímé diagnostické a dosud zachované historické markery mohou zůstat na COM1 bez ohledu na filtr, `none` proto nemusí znamenat úplně tichý port. Uživatelský TTY výstup zůstává oddělený. VBox harness volí `-LogLevel` a `-LogOutput`.

## Oddělené testovací obrazy a ověření

`bash scripts/build.sh --supervisor-staging` sestaví běžný obraz a navíc dva odděleně podepsané obrazy ze stejného jádra: `build/supervisor-staging/test.efi` (volitelná `flaky` a foreground klienti) a `build/supervisor-staging/managed-test.efi` (ruční `test`). Nejde o zvláštní kompilaci kernelu. Běžný initramfs nezahrnuje konfiguraci `test`, její klienty ani přenosovou fixture; historické `/fault`, `/svc_ok`, `/svc_fail`, `/svc_hang` v běžném archivu zatím zůstávají. Managed sada obsahuje pipe, COW, demand, IPC/TIMER_STATS, ochranu procesů, supervisor a migraci. Adopce a skutečný guest OOM mají dosud samostatné scénáře.

Příklad aktuální managed přejímky na Ubuntu (1 CPU, v CI také 2):

```bash
bash scripts/build.sh --supervisor-staging
python3 scripts/verify-supervisor-image.py --verify-managed-test
python3 scripts/qemu-smoke.py --cpus 1 --session --managed-test control \
    --ovmf-code /usr/share/OVMF/OVMF_CODE_4M.secboot.fd \
    --ovmf-vars /usr/share/OVMF/OVMF_VARS_4M.fd --timeout 720
python3 scripts/qemu-smoke.py --cpus 1 --session --managed-test test \
    --ovmf-code /usr/share/OVMF/OVMF_CODE_4M.secboot.fd \
    --ovmf-vars /usr/share/OVMF/OVMF_VARS_4M.fd --timeout 720
```

Control musí doložit nedostupnost `test`. V testovacím obrazu driver používá skutečné příkazy `service start test`, `service status test`, `service stop test` a `service restart test`. Přirozené dokončení vyžaduje skutečné výsledky klientů a kolekci; aktivní STOP/RESTART vyžaduje úklid staré skupiny a nový PID. [verify-managed-test.py](scripts/verify-managed-test.py) kontroluje raw interval, [verify-stage3-session.py](scripts/verify-stage3-session.py) celou relaci, skutečně odeslané bajty a čistý shutdown. Podpis, přesný obsah archivu a nezávislý relink kontroluje [verify-supervisor-image.py](scripts/verify-supervisor-image.py). Přejímka je rozpracovaná, nikoli automaticky úspěšná.

Dosavadní foreground párové ověření reprodukujte podle [standardního QEMU workflow](.github/workflows/qemu-smoke.yml) s `--runtime-process-regression --supervisor-image control` nebo `--supervisor-image test`, odděleně od `--managed-test`. HPET TCG pár na 256 MiB používá `--guest-oom`, PM pár `--no-hpet`; následuje nezávislé ověření páru. Guest OOM vyžaduje skutečný nedostatek rámců při demand-write, zachování ostatních procesů a obnovu alokace ([verify-oom-workload.py](scripts/verify-oom-workload.py)). Hostitelské vyčerpání fyzického alokátoru má samostatný [physical_oom_evidence.py](scripts/physical_oom_evidence.py). Simulace errno nenahrazuje guest důkaz.

### CI a reprodukce důkazů

| Workflow | Co ověřuje |
| --- | --- |
| [Host checks](.github/workflows/checks.yml) | Host Rust/C/Python testy, PowerShell parser, link, samostatný důkaz alokátoru |
| [QEMU Secure Boot smoke](.github/workflows/qemu-smoke.yml) | Podepsané běhy, TTY/GOP, služby, foreground a managed scénáře |
| [Ordinary SMP 4/8](.github/workflows/qemu-basic-smp.yml) | Běžný start, skutečný CPU roster a interaktivní relace |
| [Sustained SMP 4/8](.github/workflows/qemu-smp-soak.yml) | Oddělená podepsaná 60s runtime zátěž a úklid |
| [Absent ACPI timers](.github/workflows/qemu-clock-bootstrap.yml) | Varianty bez ACPI referencí, fallback a skutečné relace |

Syntetické logy testují ověřovače, nejsou výstupem guestu. Raw COM1, skutečné vstupy QMP/klávesnice, ESP, ELF a hashe v receipts patří k odpovídajícímu workflow a revizi. Přesný kontrakt určuje ověřovač dané revize. Výsledky hostu ani QEMU neprokazují fyzickou přejímku.

## Experimentální profily zařízení

Následující přepínače jsou historické vývojové přírůstky etapy 4 pro reprodukci izolovaných zkoušek, nikoli plné ovladače běžného systému. Dosud používají zvláštní přejímací buildy; podle [AGENTS.md](AGENTS.md) musí být jejich testovací logika oddělena od produkční implementace. Spouštějte je jen ve vyhrazené VM s novým testovacím médiem, nikdy nad existujícím diskem nebo fyzickým HP.

| Přepínač build.sh | Rozsah a hranice |
| --- | --- |
| `--ahci-dma` | Životnost DMA bufferů, limit adres, zastavení/reset; VBox `-AhciDma` |
| `--ahci-block` | Izolované čtení/zápis/flush a studený restart; VBox `-AhciBlock` |
| `--nvme-block` | Reset/enable, Identify, I/O fronty, blokové čtení/zápis/flush; ne obecná runtime aktivace |
| `--virtio-net` | Moderní VirtIO PCI, VERSION_1/MAC, dvě split fronty a DMA; ne runtime síťová vrstva |
| `--xhci` | Command/event ring, port/slot lifecycle a DMA; ne enumerace USB, HID ani Mass Storage |

AHCI má historické důkazy pro revizi `af9ceca`; nepřenášejí se automaticky na novou revizi. [NVMe](kernel/nvme.rs) a [blokové rozhraní](kernel/block.rs) pracují s explicitním vlastnictvím prostředků. [DMA](kernel/dma.rs) a device window stránkování umožňují respektovat adresní schopnosti zařízení včetně vysokých BARů. Dosavadní NVMe profil ověřuje PCI identitu, skutečná CQ dokončení a flush, potvrzené vypnutí a celý export nového disku po čtecím startu. Běžný obraz NVMe neaktivuje; NVMe není akceptováno.

Izolovaná NVMe zkouška ve Windows vyžaduje použitelný Extension Pack 7.1.12 (ověřit `VBoxManage list extpacks`):

```powershell
wsl -d Ubuntu-24.04 -- bash scripts/build.sh --nvme-block
.\scripts\test-vbox.ps1 -NvmeBlock -Cpus 1
.\scripts\test-vbox.ps1 -NvmeBlock -Cpus 2
```

Doplňkové izolované profily QEMU na Ubuntu:

```bash
bash scripts/build.sh --nvme-block
python3 scripts/qemu-nvme.py --cpus 1 \
    --ovmf-code /usr/share/OVMF/OVMF_CODE_4M.secboot.fd \
    --ovmf-vars /usr/share/OVMF/OVMF_VARS_4M.fd
bash scripts/build.sh --virtio-net
python3 scripts/qemu-virtio-net.py --cpus 1 \
    --ovmf-code /usr/share/OVMF/OVMF_CODE_4M.secboot.fd \
    --ovmf-vars /usr/share/OVMF/OVMF_VARS_4M.fd
bash scripts/build.sh --xhci
python3 scripts/qemu-xhci.py --cpus 1 \
    --ovmf-code /usr/share/OVMF/OVMF_CODE_4M.secboot.fd \
    --ovmf-vars /usr/share/OVMF/OVMF_VARS_4M.fd
```

Všechny tři nástroje ([NVMe](scripts/qemu-nvme.py), [VirtIO-net](scripts/qemu-virtio-net.py), [xHCI](scripts/qemu-xhci.py)) přijímají také `--cpus 2`. Před každým scénářem musí odpovídat build profil. VirtIO-net používá privátní socketpair bez hostitelské sítě a porovnává RX/TX s nezávislou PCAP. xHCI přes QMP připojuje a odpojuje emulovanou USB klávesnici, ale neověřuje přenos znaků; VBox harness profily VirtIO-net a xHCI odmítá. Stav ověření a nedostatky ovladačů určuje plán. Před návratem k běžnému bootu vždy znovu sestavte `bash scripts/build.sh` bez přepínačů.

## Historické podklady

- [Historie etapy 3 před dokončením](docs/HISTORY_STAGE3_BEFORE_COMPLETION.md), [stav k 20. 11. 2026](docs/STAGE3_STATUS_2026-11-20.md), [handoff vstupu/logování](docs/HANDOFF_STAGE3_INPUT_LOGGING_2026-11-20.md) a [handoff PS/2](docs/HANDOFF_STAGE3_PS2_2026-11-20.md) jsou dobové podklady.
- Původní úspěšné demand/COW a SMP důkazy z revize [2023723](https://github.com/filipbcz/AgentOS/commit/2023723cc59bc0b7fd496d45f2acece21cb8e021) patří tehdejšímu bootovacímu kontraktu. Vývojová větev `dev/stage3-ipc-validation` byla 23. 11. 2026 sloučena do `main` ([PR #1](https://github.com/filipbcz/AgentOS/pull/1)); sloučení není fyzická přejímka.
- Starší bootovací logy, pevný registr s automatickým `flaky` a původní HPET-only časová smlouva nejsou návodem k rozšiřování současného OS. Historický výsledek reprodukujte z jeho vlastního commitu, nástrojů a artefaktů.

Pro aktuální závazné požadavky a další implementaci používejte [ZADANI.md](ZADANI.md), [PLAN_IMPLEMENTACE.md](PLAN_IMPLEMENTACE.md) a [AGENTS.md](AGENTS.md).
