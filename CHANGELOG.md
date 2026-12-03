# Changelog

## Fixed

- Added explicit `System.IO` imports for filesystem and firewall exception types.
- Fixed nullable tuple inference when preserving a selected connection across refreshes.
- Verified the .NET 8 Release build, WPF XAML compilation, and all 68 xUnit tests.
- Checked Windows Firewall COM status and NetShield-rule enumeration without modifying firewall rules.
