# AgentOS

AgentOS je vyvíjený nativní 64bitový operační systém pro x86-64 s vlastním modulárním jádrem v Rustu (`no_std`). Využívá otevřené standardy UEFI, ACPI a PCI/PCIe. Cílem je bezpečný, úsporný systém, ve kterém mohou AI agenti pracovat přes systémové služby a řízená oprávnění. Později má podporovat také vybrané linuxové programy bez rekompilace; nejde o linuxovou distribuci.

## Co už lze vyzkoušet

- Vlastní podepsaný UEFI obraz s jádrem a initramfs.
- Textový shell přes COM1 a PS/2/GOP: `help`, `pid`, `echo`, `cat /etc/os-release`, `services` a `exit`.
- Nativní ELF programy, izolaci procesů, plánování více CPU, demand paging, copy-on-write, roury a lokální zprávové IPC.
- Správu služeb a jejich životního cyklu. Oddělený vývojový obraz umožňuje ručně spustit ověřovací službu `test`.

Projekt zatím není stabilní vydání. Probíhá oddělování přejímacích scénářů od běžného systému. Stav ověření a otevřené požadavky určuje [plán implementace](PLAN_IMPLEMENTACE.md). QEMU slouží k vývojovým regresím, nikoli jako náhrada přejímky ve VirtualBoxu a na fyzickém HP.

## Rychlý start

V čistém Git checkoutu zvolené revize na Ubuntu 24.04 (také ve WSL) připravte [potřebné nástroje a připnuté verze](DOKUMENTACE.md#prostredi-a-sestaveni). Z kořene projektu spusťte:

```bash
bash scripts/check-build.sh
bash scripts/build.sh
```

Výsledkem je `build/agentos.efi`. Ve Windows lze stejné příkazy spustit přes `wsl -d Ubuntu-24.04 -- bash`. Obraz používá místní testovací podpisový klíč. Vyzkoušejte jej v izolované VM podle [postupu pro QEMU](DOKUMENTACE.md#bezny-beh-v-qemu) nebo [postupu pro VirtualBox](DOKUMENTACE.md#virtualbox); nejde o instalační obraz pro fyzický disk.

## Dokumentace

| Dokument | Obsah |
| --- | --- |
| [DOKUMENTACE.md](DOKUMENTACE.md) | Sestavení, řešení potíží, architektura, rozhraní, ověření a experimentální profily |
| [ZADANI.md](ZADANI.md) | Závazné technické požadavky a cíle |
| [PLAN_IMPLEMENTACE.md](PLAN_IMPLEMENTACE.md) | Autoritativní stav, etapy, závislosti a důkazy |
| [AGENTS.md](AGENTS.md) | Závazná pravidla vývoje pro lidi i AI agenty |

Před změnami si přečtěte zadání, plán a `AGENTS.md`. Přejímací logika musí být oddělena od produkčního kódu. Historické výsledky automaticky nepotvrzují funkčnost nové revize.
