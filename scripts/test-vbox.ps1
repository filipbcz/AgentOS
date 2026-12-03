param([ValidateSet('signed','loader','kernel','initrd')][string]$Case='signed',
      [ValidateSet(1,2)][int]$Cpus=2,
      [switch]$Shell,
      [switch]$Keyboard,
      [ValidateSet('quiet','info','debug')][string]$LogLevel='info',
      [ValidateSet('serial','screen','both','none')][string]$LogOutput='both',
      [ValidateSet('piix3','ich9')][string]$PciChipset,
      [switch]$DeviceIrq,
      [switch]$AhciDma,
      [switch]$AhciBlock,
      [switch]$NvmeBlock,
      [ValidateSet('control','staged')][string]$Stage3)
if ($Stage3 -and ($Case -ne 'signed' -or $AhciDma -or $AhciBlock -or $NvmeBlock -or $DeviceIrq -or $PciChipset)) {
    throw 'Stage-3 runtime requires an ordinary signed VM profile'
}
$ErrorActionPreference='Stop'
if ($Shell -and $Case -ne 'signed') { throw '-Shell requires the signed case' }
if ($Keyboard -and !$Shell) { throw '-Keyboard requires -Shell' }
$blockProfile=$AhciBlock -or $NvmeBlock
if (($AhciBlock -and $NvmeBlock) -or ($blockProfile -and ($AhciDma -or $DeviceIrq))) {
    throw 'Use a separate VM for each block profile'
}
if ($DeviceIrq -or $AhciDma -or $blockProfile) {
    if ($PciChipset -and $PciChipset -ne 'ich9') { throw 'The device profile requires ICH9' }
    $PciChipset='ich9'
}
if ($PciChipset -and $Case -ne 'signed') { throw 'PCI discovery requires a signed boot' }
$root=Split-Path $PSScriptRoot
Set-Location $root
# Prevent simultaneous VirtualBox/NEM power-on from this workspace.
$lock=[IO.File]::Open((Join-Path $root 'build/test.lock'),'OpenOrCreate','ReadWrite','None')
$interactive=$Shell -or [bool]$Stage3
$serial=$null
$vmRegistered=$false
$previousPowerState=0
try {
if (-not ('AgentOS.HostPower' -as [type])) {
    Add-Type -Namespace AgentOS -Name HostPower -MemberDefinition @'
[System.Runtime.InteropServices.DllImport("kernel32.dll")]
public static extern uint SetThreadExecutionState(uint flags);
public const uint SystemRequired = 0x80000001; // continuous, system awake
public const uint Continuous = 0x80000000;
'@
}
$previousPowerState=[AgentOS.HostPower]::SetThreadExecutionState([AgentOS.HostPower]::SystemRequired)
if (!$previousPowerState) { throw 'Windows could not hold the host awake for the timed VM run' }
$vbox=Join-Path $env:ProgramFiles 'Oracle\VirtualBox\VBoxManage.exe'
function VBox { & $vbox @args; if ($LASTEXITCODE) { throw "VBoxManage failed: $($args[0])" } }
function Receive-Serial($State) {
    if ($null -eq $State) { return }
    $received=0
    while ($received -lt 65536) {
        if ($null -eq $State.Read) {
            $State.Read=$State.Stream.ReadAsync($State.Buffer,0,$State.Buffer.Length)
        }
        if (!$State.Read.IsCompleted) { return }
        $count=$State.Read.GetAwaiter().GetResult()
        $State.Read=$null
        if ($count -eq 0) { throw 'COM1 pipe closed' }
        $State.Log.Write($State.Buffer,0,$count)
        $State.Log.Flush()
        $received+=$count
        if ($State.Log.Length -gt 8MB) { throw 'COM1 capture exceeded the 8 MiB test limit' }
        [void]$State.Text.Append([Text.Encoding]::ASCII.GetString($State.Buffer,0,$count))
    }
}
function Wait-Serial($State,[string]$Pattern,[int]$Offset=0,[int]$Seconds=10) {
    $wait=[Diagnostics.Stopwatch]::StartNew()
    do {
        Receive-Serial $State
        $text=$State.Text.ToString($Offset,$State.Text.Length-$Offset)
        $clean=$text
        if ($null -ne $sessionPlan) { $clean=[regex]::Replace($text,$sessionPlan.kernel_event_pattern,'') }
        if ([regex]::IsMatch($clean,$Pattern)) { return }
        if ($Pattern -eq 'exit status 0\r\nagentos> ' -and
            $clean -match 'exit status ([1-9][0-9]*)\r\nagentos> ') {
            throw "Foreground program exited with status $($Matches[1]): $dir"
        }
        if ($text -match 'SMP FAILED|FATAL VECTOR|SHELL FAILED|AGENTOS PCI FAILED|BdsDxe: No bootable option') { throw "Guest failed while waiting for $Pattern" }
        Start-Sleep -Milliseconds 25
    } while ($wait.Elapsed.TotalSeconds -lt $Seconds)
    throw "Timed out waiting for shell response: $Pattern"
}
function Send-Serial($State,[string]$Command) {
    # A fixed 2-ms host delay is NOT UART RX flow control on VirtualBox/NEM.
    # An asynchronous USER EXIT can monopolize the guest UART during input.
    # Confirm each actual TTY echo before sending the next byte.
    $bytes=[Text.Encoding]::ASCII.GetBytes($Command+"`r")
    $offset=$State.Text.Length
    $echoed=''
    for ($index=0; $index -lt $bytes.Length; $index++) {
        $byte=$bytes[$index]
        $echo=if ($byte -eq 13) { "`r`n" }
              elseif ($byte -eq 8) { "`b `b" }
              else { [string][char]$byte }
        $echoed+=$echo
        $State.Stream.WriteByte($byte)
        $State.Input.WriteByte($byte)
        $State.Input.Flush()
        $ack=[Diagnostics.Stopwatch]::StartNew()
        $confirmed=$false
        do {
            Receive-Serial $State
            $raw=$State.Text.ToString($offset,$State.Text.Length-$offset)
            # Only complete, well-formed kernel EXIT/KILL events are removed.
            $clean=if ($null -ne $sessionPlan) {
                [regex]::Replace($raw,$sessionPlan.kernel_event_pattern,'')
            } else { $raw }
            if ($byte -eq 13) {
                # Enter can execute and print the reply before the host polls.
                $confirmed=$clean.StartsWith($echoed,[StringComparison]::Ordinal)
            } else {
                # Exact match also waits for any in-flight kernel event to
                # finish printing before we transmit the next input byte.
                $confirmed=[string]::Equals($clean,$echoed,[StringComparison]::Ordinal)
            }
            if ($confirmed) { break }
            if ($raw -match 'SMP FAILED|FATAL VECTOR|SHELL FAILED') {
                throw 'Guest failed while acknowledging COM1 input'
            }
            Start-Sleep -Milliseconds 10
        } while ($ack.Elapsed.TotalSeconds -lt 10)
        if (!$confirmed) {
            $hexByte='{0:X2}' -f [int]$byte
            throw "COM1 echo missing after byte $($index+1)/$($bytes.Length) (0x$hexByte) for '$Command': expected $($echoed.Length) echo chars, observed $($clean.Length). Guest may have processed input even when UART TX failed."
        }
        # An echo acknowledges the guest's write to the emulated UART, not
        # completion of its transmitter or its RX interrupt/EOI. Permit
        # VirtualBox/NEM to finish both before injecting the next byte.
        # Deliberately keep the strict full-transcript verifier unchanged.
        Start-Sleep -Milliseconds 20
    }
}
# Exercise the real PS/2 controller; VBox's API accepts PC/XT Set 1, then
# the device translates it to the scan set configured by the guest.
function Send-Keyboard([string]$Command) {
    if ($Command -notmatch '^[\x08 -~]+$') { throw 'PS/2 injection requires US ASCII or Backspace' }
    foreach ($key in $Command.ToCharArray()) {
        if ([int]$key -eq 8) { VBox controlvm $vm keyboardputscancode 0e 8e }
        else { VBox controlvm $vm keyboardputstring ([string]$key) }
        Start-Sleep -Milliseconds 15
    }
    VBox controlvm $vm keyboardputscancode 1c 9c
}
function Verify-Console([string]$Path,[string]$Before='') {
    $imageArgs=@('--after',$Path,'--level',$LogLevel,'--output',$LogOutput)
    if ($Before) { $imageArgs+=@('--before',$Before,'--response','ps2-ok') }
    & python "$PSScriptRoot/verify-console-image.py" @imageArgs
    if ($LASTEXITCODE -ne 0) { throw "Actual GOP glyph verification failed: $Path" }
}
function Wait-WorkerExits($State,[int]$Offset,[int]$Count) {
    # Match the 30-second host budget used by the independent QEMU runner.
    # This remains strict: only real, complete child EXIT records count.
    $wait=[Diagnostics.Stopwatch]::StartNew()
    $exits=@()
    do {
        Receive-Serial $State
        $text=$State.Text.ToString($Offset,$State.Text.Length-$Offset)
        $exits=[regex]::Matches($text,$sessionPlan.worker_exit_pattern)
        if ($exits.Count -ge $Count) { return }
        if ($text -match 'SMP FAILED|FATAL VECTOR|SHELL FAILED') { throw 'Guest failed during restart' }
        Start-Sleep -Milliseconds 25
    } while ($wait.Elapsed.TotalSeconds -lt 30)

    # Failure-only diagnostic, not an acceptance shortcut. Query the live
    # manager through the real shell IPC path before the VM is powered off.
    # This distinguishes backoff, stuck STARTING/RUNNING, and missing UART
    # records; the run must still fail even if the probe completes.
    $observed=$exits.Count
    $flakyStatus='no manager reply'
    try {
        $probeOffset=$State.Text.Length
        Send-Serial $State 'services'
        $probeClock=[Diagnostics.Stopwatch]::StartNew()
        do {
            Receive-Serial $State
            $probe=$State.Text.ToString($probeOffset,$State.Text.Length-$probeOffset)
            if ($probe -match 'flaky: (?:down|starting|running|backoff|failed|stopped) \(attempts=[0-9]+\)') {
                $flakyStatus=$Matches[0]
                break
            }
            Start-Sleep -Milliseconds 25
        } while ($probeClock.Elapsed.TotalSeconds -lt 5)
    } catch {
        $flakyStatus="diagnostic IPC error: $($_.Exception.Message)"
    }
    throw "Service RESTART incomplete after 30 host seconds: observed $observed/$Count EXIT records; manager state: $flakyStatus"
}
$sessionPlan=$null
$tag=[Guid]::NewGuid().ToString('N').Substring(0,10)
$vm="AgentOS-$Case-$tag"
$relative="build/runs/$vm"
$dir=(New-Item -Type Directory -Path $relative).FullName
# Refuse stale signed images and uncommitted/modified source. The WSL build
# emits build-provenance.json only after signing and signature verification.
$sourceCommit=(& git -C $root rev-parse --verify HEAD)
if ($LASTEXITCODE -ne 0 -or !$sourceCommit) { throw 'Git source revision cannot be established' }
$sourceCommit=$sourceCommit.Trim()
$dirty=@(& git -C $root status --porcelain --untracked-files=normal)
if ($LASTEXITCODE -ne 0 -or $dirty.Count -ne 0) {
    throw 'VM acceptance requires a clean committed source tree'
}
& python "$PSScriptRoot/verify-vm-evidence.py" --root $root --commit $sourceCommit
if ($LASTEXITCODE -ne 0) { throw 'Signed EFI build provenance check failed; rebuild from this exact commit' }
if ($Case -eq 'signed') {
    # Run the same production allocator regression in the Linux build environment.
    & wsl -d Ubuntu-24.04 -- python3 scripts/physical_oom_evidence.py --directory $relative --commit $sourceCommit
    if ($LASTEXITCODE -ne 0) { throw 'Separate physical allocator OOM regression failed' }
}
$vboxVersion=(& $vbox --version).Trim()
$buildProfile=(Get-Content -Raw (Join-Path $root 'build/build-provenance.json') | ConvertFrom-Json).profile
if ([bool]$AhciDma -ne ($buildProfile -eq 'ahci-dma')) { throw 'Use build.sh --ahci-dma with -AhciDma, or build.sh for normal boots' }
if ([bool]$AhciBlock -ne ($buildProfile -eq 'ahci-block')) { throw 'Use build.sh --ahci-block with -AhciBlock' }
if ([bool]$NvmeBlock -ne ($buildProfile -eq 'nvme-block')) { throw 'Use build.sh --nvme-block with -NvmeBlock' }
if ($buildProfile -in @('virtio-net','xhci')) { throw 'Isolated QEMU device profile has no VirtualBox acceptance yet; rebuild the default image' }
if ($NvmeBlock) {
    $packs=(& $vbox list extpacks | Out-String)
    if ($LASTEXITCODE -ne 0 -or $packs -notmatch '(?im)^\s*Pack no\.\s*\d+:\s*Oracle (?:VM )?VirtualBox Extension Pack\s*$' -or
        $packs -notmatch '(?im)^\s*Version:\s*7\.1\.12\s*$' -or $packs -notmatch '(?im)^\s*Usable:\s*true\s*$') {
        throw 'NVMe VM profile requires the usable Oracle VirtualBox Extension Pack 7.1.12'
    }
}
if ($LASTEXITCODE -ne 0 -or $vboxVersion -notmatch '^7\.1\.12(?:r[0-9]+)?$') {
    throw "VirtualBox 7.1.12 required for comparable acceptance: $vboxVersion"
}
$buildReceiptHash=(Get-FileHash (Join-Path $root 'build/build-provenance.json') -Algorithm SHA256).Hash.ToLowerInvariant()
$harnessHash=(Get-FileHash (Join-Path $PSScriptRoot 'test-vbox.ps1') -Algorithm SHA256).Hash.ToLowerInvariant()
$efi=if ($Stage3 -eq 'staged') { 'build/vbox-stage3/test.efi' } else { 'build/agentos.efi' }
if ($Case -ne 'signed') {
    & python scripts/tamper.py $efi "$relative/changed.efi" $Case
    if ($LASTEXITCODE) { throw 'mutation failed' }
    $efi="$relative/changed.efi"
}
$bootImageHash=(Get-FileHash (Join-Path $root $efi) -Algorithm SHA256).Hash.ToLowerInvariant()
& wsl -d Ubuntu-24.04 -- bash scripts/disk.sh $relative $efi "$LogLevel $LogOutput"
if ($LASTEXITCODE) { throw 'disk build failed' }
VBox convertfromraw "$dir\esp.raw" "$dir\esp.vdi" --format VDI
VBox createvm --name $vm --basefolder $dir --ostype Other_64 --register
$vmRegistered=$true
VBox modifyvm $vm --memory 256 --cpus $Cpus --firmware efi64 --paravirt-provider minimal --x86-hpet on --graphicscontroller vmsvga --vram 16 --ioapic on --nic1 none --audio-enabled off --boot1 disk --boot2 none --boot3 none --boot4 none --uart1 0x3f8 4
if ($Keyboard) { VBox modifyvm $vm --keyboard ps2 }
if ($PciChipset) {
    VBox modifyvm $vm --chipset $PciChipset --nic1 nat --nic-type1 virtio --cable-connected1 off
}
if ($DeviceIrq) {
    $ox='VBoxInternal/Devices/oxpcie958uart/0'
    VBox setextradata $vm "$ox/Trusted" 1
    VBox setextradata $vm "$ox/PCIDeviceNo" 16
    VBox setextradata $vm "$ox/PCIFunctionNo" 0
    VBox setextradata $vm "$ox/Config/UartCount" 1
    VBox setextradata $vm "$ox/Config/MsiXSupported" 1
}
# One local duplex pipe per VM carries the actual UART bytes in both directions.
# Keep a read outstanding even while the harness checks an echo or screenshot.
function Open-Serial([string]$filename) {
    $state=@{Stream=$null; Read=$null; Log=$null; Input=$null;
          Buffer=(New-Object byte[] 4096); Text=(New-Object Text.StringBuilder)}
    $state.Stream=[IO.Pipes.NamedPipeServerStream]::new($vm,'InOut',1,'Byte','Asynchronous',65536,65536)
    $state.Connection=$state.Stream.WaitForConnectionAsync()
    $state.Log=[IO.File]::Open("$dir\$filename",'CreateNew','Write','ReadWrite')
    if ($interactive -and $filename -eq 'serial-com1.log') {
        $state.Input=[IO.File]::Open("$dir\com1-input.bin",'CreateNew','Write','ReadWrite')
    }
    return $state
}
$serial=if ($blockProfile) { Open-Serial 'block-write-com1.log' } else { Open-Serial 'serial-com1.log' }
VBox modifyvm $vm --uart-mode1 client "\\.\pipe\$vm"
if ($AhciDma -or $blockProfile) {
    $diskName=if ($blockProfile) { 'block' } else { 'dma' }
    & python "scripts/ahci_${diskName}_evidence.py" --create "$dir\$diskName.raw"
    if ($LASTEXITCODE) { throw 'Block/DMA fixture creation failed' }
    VBox convertfromraw "$dir\$diskName.raw" "$dir\$diskName.vdi" --format VDI
    VBox modifyvm $vm --iommu none
    if ($NvmeBlock) {
        # Fresh, dedicated file-backed NVMe namespace; boot stays on AHCI.
        VBox storagectl $vm --name SATA --add sata --controller IntelAhci --portcount 1
        VBox storageattach $vm --storagectl SATA --port 0 --device 0 --type hdd --medium "$dir\esp.vdi"
        VBox storagectl $vm --name NVMe --add pcie --controller NVMe --portcount 1 --hostiocache off --bootable off
        VBox storageattach $vm --storagectl NVMe --port 0 --device 0 --type hdd --medium "$dir\block.vdi"
    } else {
        VBox storagectl $vm --name Boot --add ide --controller PIIX4
        VBox storageattach $vm --storagectl Boot --port 0 --device 0 --type hdd --medium "$dir\esp.vdi"
        $diskOptions=@()
        if ($AhciDma) {
            VBox bandwidthctl $vm add DmaDisk --type disk --limit 32K
            $diskOptions=@('--bandwidthgroup','DmaDisk')
        }
        VBox storagectl $vm --name SATA --add sata --controller IntelAhci --portcount 1 --hostiocache off
        VBox storageattach $vm --storagectl SATA --port 0 --device 0 --type hdd --medium "$dir\$diskName.vdi" @diskOptions
        VBox setextradata $vm 'VBoxInternal/Devices/ahci/0/LUN#0/Config/IgnoreFlush' 0
        VBox setextradata $vm 'VBoxInternal/Devices/ahci/0/LUN#0/Config/IgnoreFlushAsync' 0
    }
} else {
    VBox storagectl $vm --name SATA --add sata --controller IntelAhci
    VBox storageattach $vm --storagectl SATA --port 0 --device 0 --type hdd --medium "$dir\esp.vdi"
}
VBox modifynvram $vm inituefivarstore
# Seed the db variable (including UEFI attributes), then replace its contents in this new VM.
VBox modifynvram $vm enrollmssignatures
VBox modifynvram $vm changevar --name=db "--filename=$root\build\db.esl"
VBox modifynvram $vm enrollorclpk
VBox modifynvram $vm secureboot --enable
$runSucceeded=$false
$shutdownSucceeded=$false
try {
    if ($blockProfile) {
        VBox startvm $vm --type headless
        if (!$serial.Connection.Wait(30000)) { throw 'No write-boot COM1 connection' }
        Wait-Serial $serial 'AGENTOS BLOCK READY BLOCKS=16384 SIZE=512\r\n' 0 120
        $serial.Stream.WriteByte(87) # W, only the first boot may write
        Wait-Serial $serial 'AGENTOS BLOCK FLUSH OK\r\n' 0 30
        if ($NvmeBlock) {
            Wait-Serial $serial 'AGENTOS NVME CLOSED RDY=0 MASTER=0 DMA=5\r\n' 0 30
            $firstPci=@(VBox debugvm $vm info pci verbose)
            [IO.File]::WriteAllLines("$dir\block-write-pci.txt",[string[]]$firstPci,[Text.Encoding]::ASCII)
        }
        VBox controlvm $vm poweroff
        $serial.Stream.Dispose()
        $serial.Log.Dispose()
        # Release the powered-off session and reopen the same persistent VM
        # definition. Both its enrolled varstore and disk attachments survive.
        VBox unregistervm $vm
        $vmRegistered=$false
        VBox registervm "$dir\$vm\$vm.vbox"
        $vmRegistered=$true
        VBox modifynvram $vm queryvar --name=db "--filename=$dir\block-db.esl"
        if ((Get-FileHash "$dir\block-db.esl").Hash -ne (Get-FileHash "$root\build\db.esl").Hash) {
            throw 'Cold VM lost its enrolled signing certificate'
        }
        $info=@(VBox showvminfo $vm --machinereadable)
        if ($info -notcontains 'VMState="poweroff"') { throw 'Write boot did not power off' }
        [IO.File]::WriteAllLines("$dir\block-restart.txt",[string[]]$info)
        Copy-Item -LiteralPath "$dir\$vm\Logs\VBox.log" -Destination "$dir\block-write-vbox.log"
        VBox clonemedium disk "$dir\block.vdi" "$dir\block-after.raw" --format RAW
        VBox closemedium disk "$dir\block-after.raw"
        $serial=Open-Serial 'serial-com1.log'
    }
    VBox startvm $vm --type headless
    $timer=[Diagnostics.Stopwatch]::StartNew()
    # Connect before examining guest output, regardless of interactive mode.
    if (!$serial.Connection.Wait(30000)) { throw "COM1 pipe connection missing: $dir" }
    if ($blockProfile) {
        Wait-Serial $serial 'AGENTOS BLOCK READY BLOCKS=16384 SIZE=512\r\n' 0 120
        $serial.Stream.WriteByte(82) # R, verify from a fresh kernel
    }
    Receive-Serial $serial
    $found=$false
    do {
        Start-Sleep -Milliseconds 500
        Receive-Serial $serial
        $bootText=$serial.Text.ToString()
        $found=$bootText.Contains('AGENTOS KERNEL OK STAGE 1')
        if ($Case -eq 'signed' -and $bootText -match 'SMP FAILED|FATAL VECTOR|ACPI DISCOVERY FAILED|AGENTOS PCI FAILED') {
            throw "Guest reported a boot failure: $dir"
        }
        if ($found -and $Case -eq 'signed') {
            break
        }
        if ($found -and $Case -ne 'signed') { throw 'Firmware accepted a modified boot image' }
        if ($Case -ne 'signed' -and $bootText -match 'BdsDxe: failed to load [^\r\n]*HARDDISK[^\r\n]*(Access Denied|Security Violation)') { break }
    } while ($timer.Elapsed.TotalSeconds -lt 240)
    if ($Case -eq 'signed' -and !$found) {
        throw "Kernel marker missing in COM1 capture (received $($serial.Text.Length) characters): $dir"
    }
    if ($Case -ne 'signed' -and $serial.Text.ToString() -notmatch 'BdsDxe: failed to load [^\r\n]*HARDDISK[^\r\n]*(Access Denied|Security Violation)') {
        throw "Missing firmware rejection in COM1 capture; timeout is inconclusive: $dir"
    }
    if ($Case -eq 'signed') {
        # The guest always enters its operational TTY. Capture its explicit
        # readiness state, with a preserved boot header, rather than racing
        # the old framebuffer clear one second after the raw boot marker.
        $readyTimer=[Diagnostics.Stopwatch]::StartNew()
        do {
            Receive-Serial $serial
            $readyText=$serial.Text.ToString()
            if ($readyText -match 'AGENTOS SHELL READY\r\nagentos> ') { break }
            if ($readyText -match 'SMP FAILED|FATAL VECTOR|SHELL FAILED') { throw 'Guest failed before shell readiness' }
            Start-Sleep -Milliseconds 25
        } while ($readyTimer.Elapsed.TotalSeconds -lt 30)
        if ($readyText -notmatch 'AGENTOS SHELL READY\r\nagentos> ') { throw 'Operational shell did not become ready' }
        if ($readyText.Contains('AGENTOS IDLE BEGIN') -or $readyText.Contains('AGENTOS IDLE APIC=')) {
            throw 'Idle measurement executed during boot'
        }
        & python "$PSScriptRoot/vbox_runtime_idle.py" --vm $vm --cpus $Cpus --directory $dir
        if ($LASTEXITCODE) { throw 'VirtualBox runtime idle measurement failed' }
    }
    VBox controlvm $vm screenshotpng "$dir\display.png"
    if ($PciChipset) {
        $pciDump=@(VBox debugvm $vm info pci verbose)
        [IO.File]::WriteAllLines("$dir\vbox-pci.txt",[string[]]$pciDump,[Text.Encoding]::ASCII)
    }
    # Windows readers (ReadAllText, Select-String, Python) cannot reliably open
    # serial-com1.log while the PowerShell FileStream still has a write handle.
    # No Receive-Serial calls occur during the offline checks below; any new
    # UART bytes remain in the pending read and pipe until the writer is reopened.
    $serial.Log.Flush()
    $serial.Log.Dispose()
    $serial.Log=$null
    if ($Case -eq 'signed') {
        $ids = @(& python "$PSScriptRoot/lapic_roster.py" "$dir/serial-com1.log" $Cpus)
        if ($LASTEXITCODE -ne 0) { throw "Local APIC roster check failed: $dir" }
        if (!$Stage3) {
            $workers = @(Select-String -LiteralPath "$dir\serial-com1.log" -Pattern '^AGENTOS SCHED APIC=([0-9a-f]{16}) TASK=(000000000000000[01]) PREEMPTIONS=([0-9a-f]{16}) PAGES=0000000000001000$')
            $seen = @{}
            foreach ($worker in $workers) {
                $fields = $worker.Matches[0].Groups
                $key = $fields[1].Value + '/' + $fields[2].Value
                if ($ids -notcontains $fields[1].Value -or $seen.ContainsKey($key) -or
                    [Convert]::ToUInt64($fields[3].Value,16) -lt 2) {
                    throw "Invalid preemption record: $worker"
                }
                $seen[$key] = $true
            }
            if ($seen.Count -ne 2 * $Cpus) { throw "Missing preempted workers: $dir" }
            $stress = @(Select-String -LiteralPath "$dir\serial-com1.log" -Pattern '^AGENTOS FRAME STRESS BITMAP OK HELD=([0-9a-f]{16}) FREE-BEFORE=([0-9a-f]{16}) FREE-AFTER=([0-9a-f]{16})$')
            if ($stress.Count -ne 1) { throw "Missing final bitmap comparison: $dir" }
            $fields = $stress[0].Matches[0].Groups
            if ([Convert]::ToUInt64($fields[1].Value,16) -ne 16 * $Cpus -or
                $fields[2].Value -ne $fields[3].Value) { throw "Incorrect frame accounting: $dir" }
        }
        foreach ($pattern in @('AGENTOS OWN CR3=[0-9a-f]{13}000', 'AGENTOS IDT OK: BP PF-NULL PF-GUARD PF-WP PF-NX')) {
            if (!(Select-String -LiteralPath "$dir\serial-com1.log" -Pattern $pattern -Quiet)) { throw "Missing $pattern in $dir" }
        }
        # The scratch-page probe runs in the exact-source host allocator
        # regression verified by verify-boot-log.py below, not in the guest.
        Verify-Console "$dir\display.png"
        if (!(Select-String -LiteralPath "$dir\serial-com1.log" -SimpleMatch 'AGENTOS KERNEL STACK GUARD OK' -Quiet)) {
            throw "Kernel stack guard fault probes missing: $dir"
        }
        & python "$PSScriptRoot/verify-boot-log.py" --log "$dir\serial-com1.log" --level $LogLevel --output $LogOutput --physical-oom-dir $dir --source-commit $sourceCommit
        if ($LASTEXITCODE -ne 0) { throw "BOOT.LOG sink/severity verification failed: $dir" }
        if (!$Stage3) {
            & "$PSScriptRoot/verify-processes.ps1" -Log "$dir\serial-com1.log" -ApicIds $ids
            & python "$PSScriptRoot/verify-supervisor.py" --log "$dir\serial-com1.log" --cpus $Cpus
            if ($LASTEXITCODE -ne 0) { throw "Service supervision verification failed: $dir" }
            & python "$PSScriptRoot/verify-orphans.py" --log "$dir\serial-com1.log" --cpus $Cpus
            if ($LASTEXITCODE -ne 0) { throw "Orphan reparenting verification failed: $dir" }
            & python "$PSScriptRoot/verify-cow.py" --log "$dir\serial-com1.log" --cpus $Cpus
            if ($LASTEXITCODE -ne 0) { throw "Fork/COW page isolation failed: $dir" }
            & python "$PSScriptRoot/verify-demand-paging.py" --log "$dir\serial-com1.log" --cpus $Cpus
            if ($LASTEXITCODE -ne 0) { throw "Demand paging and lazy syscall isolation failed: $dir" }
            & python "$PSScriptRoot/verify-migration.py" --log "$dir\serial-com1.log" --cpus $Cpus
            if ($LASTEXITCODE -ne 0) { throw "Actual process migration and cross-CPU state preservation failed: $dir" }
            & python "$PSScriptRoot/verify-service-manager.py" --log "$dir\serial-com1.log"
            if ($LASTEXITCODE -ne 0) { throw "Persistent service registry readiness/restart evidence failed: $dir" }
        }
        if ($interactive) {
            # Resume the same COM1 log after all boot-time file verifiers.
            $serial.Log=[IO.File]::Open("$dir\serial-com1.log",'Append','Write','ReadWrite')
            Receive-Serial $serial
            $match=[regex]::Match($serial.Text.ToString(),'(?m)^AGENTOS SHELL START PID=([0-9a-f]{16})\r\n')
            if (!$match.Success) { throw 'Managed shell identity missing' }
            $shellPid=[Convert]::ToUInt64($match.Groups[1].Value,16)
            $planArgs=@('--plan-pid',[string]$shellPid)
            if ($Keyboard) { $planArgs+='--keyboard' }
            if ($Stage3) {
                $planArgs+=@('--cpus',[string]$Cpus)
                if ($Stage3 -eq 'staged') { $planArgs+='--staged' }
                $planJson=& python "$PSScriptRoot/vbox_stage3_session.py" @planArgs
            } else {
                $planJson=& python "$PSScriptRoot/verify-stage3-session.py" @planArgs
            }
            if ($LASTEXITCODE -ne 0) { throw 'Could not load the shared stage-3 input plan' }
            $sessionPlan=$planJson | ConvertFrom-Json
            VBox controlvm $vm screenshotpng "$dir\shell-before.png"
            Verify-Console "$dir\shell-before.png"
            foreach ($step in $sessionPlan.steps) {
                if ($step.screenshot) { VBox controlvm $vm screenshotpng "$dir\shell-before.png" }
                # The idle measurement starts after the console has rendered
                # the previous management response and deferred reaps settle.
                if ($Stage3 -and $step.command -eq 'idle') {
                    $quiet=[Diagnostics.Stopwatch]::StartNew()
                    do {
                        Receive-Serial $serial
                        Start-Sleep -Milliseconds 25
                    } while ($quiet.Elapsed.TotalSeconds -lt 2)
                }
                $offset=$serial.Text.Length
                if ($step.transport -eq 'keyboard') { Send-Keyboard $step.command }
                else { Send-Serial $serial $step.command }
                $seconds=if ($step.seconds) { $step.seconds } else { 20 }
                Wait-Serial $serial $step.pattern $offset $seconds
                if ($step.adoption_gate) {
                    $match=[regex]::Match($serial.Text.ToString().Substring($offset),$step.pattern)
                    if ($match.Value -match 'STEP=0000000000000004') {
                        for ($status=60; $status -lt (62+$Cpus); $status++) {
                            Wait-Serial $serial ('AGENTOS MANAGER REAP ROOT=0000000000000001 PID=[0-9a-f]{{16}} STATUS={0:x16}' -f $status) $offset 45
                        }
                    } else {
                        $stepNumber=[int](($match.Value -replace '.*STEP=0*([1-3]) .*','$1').Trim())
                        Wait-Serial $serial ('AGENTOS MANAGER REAP ROOT=0000000000000001 PID={0} STATUS={1:x16}' -f $match.Groups[1].Value,(56+$stepNumber)) $offset 30
                    }
                }
                if ($step.wait_exits -gt 0) { Wait-WorkerExits $serial $offset $step.wait_exits }
                if ($step.screenshot) {
                    VBox controlvm $vm screenshotpng "$dir\shell-keyboard.png"
                    Verify-Console "$dir\shell-keyboard.png" "$dir\shell-before.png"
                }
            }
            Wait-Serial $serial $sessionPlan.stop_pattern 0 15
            if ($Stage3) {
                $irq='AGENTOS LAPIC IRQ APIC=[0-9a-f]{16} SELF=[0-9a-f]{16} REMOTE=[0-9a-f]{16} HANDLED=[0-9a-f]{16} TIMERS=[0-9a-f]{16}\r\n'
                Wait-Serial $serial ("(?:{0}){{{1}}}" -f $irq,$Cpus) 0 15
            }
            if ($LogLevel -in @('info','debug') -and $LogOutput -in @('serial','both')) {
                # This structured write follows the native stop record.
                # Drain it completely before hashing or powering off; a pipe
                # read can otherwise end halfway through the final line.
                Wait-Serial $serial '\[INFO\] INTERACTIVE SHELL STOPPED\r\n$' 0 15
            }
            # Freeze the final UART log before the Python verifiers read it.
            $serial.Log.Flush()
            $serial.Log.Dispose()
            $serial.Log=$null
            if ($Stage3) {
                $verifyArgs=@('--directory',$dir,'--cpus',[string]$Cpus)
                if ($Keyboard) { $verifyArgs+='--keyboard' }
                if ($Stage3 -eq 'staged') { $verifyArgs+='--staged' }
                & python "$PSScriptRoot/vbox_stage3_session.py" @verifyArgs
            } else {
                $verifyArgs=@('--log',"$dir\serial-com1.log",'--input',"$dir\com1-input.bin",'--cpus',[string]$Cpus)
                if ($Keyboard) { $verifyArgs+='--keyboard' }
                & python "$PSScriptRoot/verify-stage3-session.py" @verifyArgs
            }
            if ($LASTEXITCODE -ne 0) { throw "Stage-3 interactive verification failed: $dir" }
            & python "$PSScriptRoot/verify-boot-log.py" --log "$dir\serial-com1.log" --level $LogLevel --output $LogOutput --physical-oom-dir $dir --source-commit $sourceCommit
            if ($LASTEXITCODE -ne 0) { throw 'BOOT.LOG policy violated during interactive session' }
        }
    } elseif ($serial.Text.ToString() -notmatch 'BdsDxe: failed to load [^\r\n]*HARDDISK[^\r\n]*(Access Denied|Security Violation)') {
        throw "Missing firmware rejection in COM1 capture; timeout is inconclusive: $dir"
    }
    $runSucceeded=$true
} finally {
    # Preserve what the UEFI firmware actually displayed during a failed first boot.
    # COM1 can be absent until our loader runs; capture before powering off.
    if (!$runSucceeded) {
        try {
            VBox controlvm $vm screenshotpng "$dir\failure.png"
            Write-Warning "Captured failed VM screen before power-off: $dir\failure.png"
        } catch {
            Write-Warning "Could not capture failed VM screen: $_"
        }
    }
    try { VBox controlvm $vm poweroff; $shutdownSucceeded=$true } catch {
        if ($runSucceeded) { throw }
        Write-Warning "VM power-off after a failed run also failed: $_"
    }
    if ($NvmeBlock -and $runSucceeded -and $shutdownSucceeded) {
        try {
            $info=@(VBox showvminfo $vm --machinereadable)
            if ($info -notcontains 'VMState="poweroff"') { throw 'Read boot did not power off' }
            [IO.File]::WriteAllLines("$dir\block-read-poweroff.txt",[string[]]$info)
            VBox clonemedium disk "$dir\block.vdi" "$dir\block-read-after.raw" --format RAW
            VBox closemedium disk "$dir\block-read-after.raw"
        } catch {
            $runSucceeded=$false
            throw
        }
    }
}
} catch {
    $runError=$_.Exception.Message
    throw
} finally {
    # Close and flush host-owned COM1 capture before measuring hashes.
    # COM1.log is a reserved Windows device filename, including the extension;
    # serial-com1.log is safe for Test-Path and Get-FileHash.
    try {
        if ($null -ne $serial) {
            foreach ($handle in @($serial.Stream,$serial.Log,$serial.Input)) {
                if ($null -ne $handle) {
                    try { $handle.Dispose() } catch { Write-Warning "COM1 cleanup failed: $_" }
                }
            }
        }
    } finally {
        try {
            if ($vmRegistered) {
                # Unregister only this run's VM; its disk and logs are hashed evidence.
                VBox unregistervm $vm
            }
            $artifactHashes=@{}
            $blockFiles=@()
            if ($blockProfile) {
                $blockFiles=@('block.raw','block.vdi','block-after.raw','block-restart.txt','block-db.esl',
                              'block-write-com1.log','block-write-vbox.log','block-read-vbox.log')
                if (Test-Path -LiteralPath "$dir\$vm\Logs\VBox.log") {
                    Copy-Item -LiteralPath "$dir\$vm\Logs\VBox.log" -Destination "$dir\block-read-vbox.log"
                }
            }
            if ($NvmeBlock) {
                $blockFiles+=@('block-write-pci.txt','block-read-poweroff.txt','block-read-after.raw')
            }
            if ($AhciDma -and (Test-Path -LiteralPath "$dir\$vm\Logs\VBox.log")) {
                Copy-Item -LiteralPath "$dir\$vm\Logs\VBox.log" -Destination "$dir\vbox-ahci.log"
            }
            foreach ($name in @('esp.raw','esp.vdi','changed.efi','serial-com1.log',
                                'com1-input.bin','display.png','shell-before.png',
                                'shell-keyboard.png','idle.csv','idle-before.txt','idle-after.txt','failure.png','vbox-pci.txt','dma.raw','dma.vdi','vbox-ahci.log',
                                'physical-oom.log','physical-oom.json') + $blockFiles) {
                $file=Join-Path $dir $name
                if (Test-Path -LiteralPath $file -PathType Leaf) {
                    $artifactHashes[$name]=(Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash.ToLowerInvariant()
                }
            }
            $elapsed=if ($null -ne $timer) { [math]::Round($timer.Elapsed.TotalSeconds,3) } else { 0.0 }
            $receiptStatus='fail'
            if ($runSucceeded -and $shutdownSucceeded) { $receiptStatus='pass' }
            $receipt=[ordered]@{
                schema=1
                result=$receiptStatus
                source_commit=$sourceCommit
                build_provenance_sha256=$buildReceiptHash
                harness_sha256=$harnessHash
                virtualbox_version=$vboxVersion
                vm=$vm
                case=$Case
                cpus=$Cpus
                shell=[bool]$Shell
                keyboard=[bool]$Keyboard
                boot_log_level=$LogLevel
                boot_log_output=$LogOutput
                host_elapsed_seconds=$elapsed
                boot_image_sha256=$bootImageHash
                failure_message=$runError
                artifacts=$artifactHashes
            }
            $receiptFile=Join-Path $dir 'acceptance.json'
            if ($Case -eq 'signed') { $receipt.physical_oom_contract='host-shared-allocator-v2' }
            if ($Stage3) { $receipt.stage3_runtime=$Stage3 }
            if ($PciChipset) { $receipt.pci_chipset=$PciChipset }
            if ($DeviceIrq) { $receipt.device_irqs=$true }
            if ($AhciDma) { $receipt.ahci_dma=$true }
            if ($AhciBlock) { $receipt.ahci_block=$true }
            if ($NvmeBlock) { $receipt.nvme_block=$true }
            $tempReceipt="$receiptFile.tmp"
            $json=$receipt | ConvertTo-Json -Depth 6
            [IO.File]::WriteAllText($tempReceipt,$json+[Environment]::NewLine,[Text.UTF8Encoding]::new($false))
            Move-Item -LiteralPath $tempReceipt -Destination $receiptFile -Force
            if ($receipt.result -eq 'pass') {
                # Validate the completed receipt before reporting success.
                & python "$PSScriptRoot/verify-vm-evidence.py" --root $root --run-dir $dir
                if ($LASTEXITCODE -ne 0) {
                    $receipt.result='fail'
                    $receipt.failure_message='VM evidence receipt failed independent validation'
                    [IO.File]::WriteAllText($tempReceipt,($receipt | ConvertTo-Json -Depth 6)+[Environment]::NewLine,
                                            [Text.UTF8Encoding]::new($false))
                    Move-Item -LiteralPath $tempReceipt -Destination $receiptFile -Force
                    throw 'VM evidence validation failed; acceptance was not recorded'
                }
            }
        } catch {
            if ($runSucceeded) { throw }
            Write-Warning "Unable to write failure evidence receipt: $_"
        } finally {
            if ($previousPowerState) {
                [void][AgentOS.HostPower]::SetThreadExecutionState(($previousPowerState -bor [AgentOS.HostPower]::Continuous))
            }
            $lock.Dispose()
        }
    }
}
Write-Output "Verified $Case ($Cpus vCPUs): $dir"
Write-Output "VM_ACCEPTANCE_JSON=$dir\acceptance.json"
