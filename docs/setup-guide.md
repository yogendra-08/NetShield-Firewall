# Setup guide

## Requirements
* Windows 10 or 11
* [.NET 8 SDK](https://dotnet.microsoft.com/download/dotnet/8.0) (`dotnet --version` should print 8.x)
* Visual Studio 2022 17.8+ (optional) or any editor with the `dotnet` CLI

## Build and test
```powershell
cd NetShield
dotnet restore
dotnet build -c Release
dotnet test
```

## Run
```powershell
dotnet run --project src/NetShield
```
Without administrator rights you can monitor and view rules. To create, edit or delete rules use **Settings → Restart as administrator** (UAC prompt), or start the terminal as administrator.

## Verify the firewall integration yourself
1. Run as administrator and use **Block IP** with `203.0.113.5` (a documentation address).
2. Open `wf.msc` (Windows Defender Firewall with Advanced Security) → Outbound Rules. A rule named `NetShield_xxxxxxxx_Block_Outbound_203.0.113.5` in group `NetShield` appears.
3. Close NetShield. The rule is still there (rules belong to Windows).
4. Reopen NetShield, select the rule in **Firewall Rules**, delete it, confirm it disappears from `wf.msc`.

## Publish
```powershell
dotnet publish src/NetShield -c Release -r win-x64 --self-contained false -o publish
```
Self-contained single file: add `-p:PublishSingleFile=true --self-contained true`.

## Data locations
* Event log: `%LocalAppData%\NetShield\netshield.db`
