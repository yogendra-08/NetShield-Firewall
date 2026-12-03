using NetShield.Commands;
using NetShield.Models;
using NetShield.Services;

namespace NetShield.ViewModels;

public sealed class ConnectionsViewModel : ObservableObject
{
    private readonly IConnectionService _connections;
    private readonly IFirewallStateService _firewall;
    private readonly IDialogService _dialogs;
    private string _searchText = string.Empty;
    private bool _showListening;
    private IReadOnlyList<ConnectionRow> _rows = Array.Empty<ConnectionRow>();
    private ConnectionRow? _selected;
    private string _summary = string.Empty;
    private string? _error;

    public ConnectionsViewModel(IConnectionService connections, IFirewallStateService firewall, IDialogService dialogs)
    {
        _connections = connections;
        _firewall = firewall;
        _dialogs = dialogs;

        RefreshCommand = new AsyncRelayCommand(() => _connections.RefreshAsync());
        BlockSelectedIpCommand = new RelayCommand(
            () => _dialogs.ShowRuleEditor(AddRuleMode.BlockIp, presetAddress: Selected?.BlockableRemoteIp),
            () => Selected?.BlockableRemoteIp is not null);

        _connections.Updated += (_, _) => Rebuild();
        _firewall.Changed += (_, _) => Rebuild();
        Rebuild();
    }

    public string SearchText { get => _searchText; set { if (SetProperty(ref _searchText, value)) Rebuild(); } }
    public bool ShowListening { get => _showListening; set { if (SetProperty(ref _showListening, value)) Rebuild(); } }
    public IReadOnlyList<ConnectionRow> Rows { get => _rows; private set => SetProperty(ref _rows, value); }
    public ConnectionRow? Selected { get => _selected; set => SetProperty(ref _selected, value); }
    public string Summary { get => _summary; private set => SetProperty(ref _summary, value); }
    public string? Error { get => _error; private set => SetProperty(ref _error, value); }

    public AsyncRelayCommand RefreshCommand { get; }
    public RelayCommand BlockSelectedIpCommand { get; }

    private void Rebuild()
    {
        var rules = _firewall.Rules;
        (int ProcessId, string LocalPort, string RemoteAddress, string RemotePort)? selectedKey =
            Selected is null ? null : (Selected.ProcessId, Selected.LocalPort, Selected.RemoteAddress, Selected.RemotePort);

        var query = _connections.Snapshot
            .Where(c => ShowListening || c.State != TcpConnectionState.Listen)
            .Select(c => ConnectionRow.From(c, rules));

        if (!string.IsNullOrWhiteSpace(SearchText))
        {
            var text = SearchText.Trim();
            query = query.Where(r =>
                r.ProcessName.Contains(text, StringComparison.OrdinalIgnoreCase) ||
                r.RemoteAddress.Contains(text, StringComparison.OrdinalIgnoreCase) ||
                r.LocalPort.Contains(text) || r.RemotePort.Contains(text) ||
                r.State.Contains(text, StringComparison.OrdinalIgnoreCase));
        }

        var list = query.ToList();
        Rows = list;
        Selected = selectedKey is null ? null : list.FirstOrDefault(r => (r.ProcessId, r.LocalPort, r.RemoteAddress, r.RemotePort) == selectedKey);
        Summary = $"{list.Count} connection(s) · TCP only · refreshed every 3 seconds";
        Error = _connections.LastError;
    }
}
