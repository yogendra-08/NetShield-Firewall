using NetShield.Commands;
using NetShield.Models;
using NetShield.Services;

namespace NetShield.ViewModels;

/// <summary>Backs the add/edit rule dialog in its three modes: general rule, block IP, block port.</summary>
public sealed class AddRuleViewModel : ObservableObject
{
    private readonly IFirewallRuleManager _manager;
    private readonly IDialogService _dialogs;
    private readonly ManagedFirewallRule? _existing;
    private RuleDirection _direction;
    private RuleAction _action;
    private RuleProtocol _protocol;
    private string _remoteAddress = string.Empty;
    private string _port = string.Empty;
    private string _applicationPath = string.Empty;
    private string? _errorText;
    private bool _isBusy;

    public AddRuleViewModel(IFirewallRuleManager manager, IDialogService dialogs, AddRuleMode mode,
        ManagedFirewallRule? existing = null, string? presetAddress = null)
    {
        _manager = manager;
        _dialogs = dialogs;
        _existing = existing;
        Mode = existing is null ? mode : AddRuleMode.General;

        _direction = RuleDirection.Outbound;
        _action = RuleAction.Block;
        _protocol = RuleProtocol.Any;

        switch (Mode)
        {
            case AddRuleMode.BlockIp:
                Title = "Block IP address";
                Subtitle = "Creates a Windows Firewall rule that blocks traffic to or from one address or range.";
                _remoteAddress = presetAddress ?? string.Empty;
                break;
            case AddRuleMode.BlockPort:
                Title = "Block port";
                Subtitle = "Creates a Windows Firewall rule that blocks a TCP or UDP port.";
                _protocol = RuleProtocol.Tcp;
                _direction = RuleDirection.Inbound;
                break;
            default:
                Title = existing is null ? "Add firewall rule" : "Edit firewall rule";
                Subtitle = "Combine an address, port and application. At least one filter is required.";
                _action = RuleAction.Allow;
                break;
        }

        if (existing is not null)
        {
            _direction = existing.Direction;
            _action = existing.Action;
            _protocol = existing.Protocol;
            _remoteAddress = existing.RemoteAddress ?? string.Empty;
            _port = existing.Port ?? string.Empty;
            _applicationPath = existing.ApplicationPath ?? string.Empty;
        }

        SaveCommand = new AsyncRelayCommand(SaveAsync, () => !IsBusy);
        CancelCommand = new RelayCommand(() => CloseRequested?.Invoke(this, false));
        BrowseCommand = new RelayCommand(() =>
        {
            var path = _dialogs.PickExecutable();
            if (path is not null) ApplicationPath = path;
        });
    }

    public event EventHandler<bool>? CloseRequested;

    public AddRuleMode Mode { get; }
    public string Title { get; }
    public string Subtitle { get; }
    public string SubmitText => _existing is null ? "Create rule" : "Save changes";

    public bool ShowAction => Mode == AddRuleMode.General;
    public bool ShowAddress => Mode != AddRuleMode.BlockPort;
    public bool ShowProtocol => Mode != AddRuleMode.BlockIp;
    public bool ShowPort => Mode != AddRuleMode.BlockIp;
    public bool ShowApplication => Mode == AddRuleMode.General;

    public RuleDirection Direction { get => _direction; set { if (SetProperty(ref _direction, value)) OnPropertyChanged(nameof(PortHelp)); } }
    public RuleAction Action { get => _action; set => SetProperty(ref _action, value); }
    public RuleProtocol Protocol { get => _protocol; set => SetProperty(ref _protocol, value); }
    public string RemoteAddress { get => _remoteAddress; set => SetProperty(ref _remoteAddress, value); }
    public string Port { get => _port; set => SetProperty(ref _port, value); }
    public string ApplicationPath { get => _applicationPath; set => SetProperty(ref _applicationPath, value); }
    public string? ErrorText { get => _errorText; private set => SetProperty(ref _errorText, value); }
    public bool IsBusy { get => _isBusy; private set => SetProperty(ref _isBusy, value); }

    public string PortHelp => Direction == RuleDirection.Inbound
        ? "Inbound: the port on this computer that others connect to."
        : "Outbound: the port on the remote computer this PC connects to.";

    public AsyncRelayCommand SaveCommand { get; }
    public RelayCommand CancelCommand { get; }
    public RelayCommand BrowseCommand { get; }

    private async Task SaveAsync()
    {
        ErrorText = null;
        var request = new FirewallRuleRequest(
            Direction,
            ShowAction ? Action : RuleAction.Block,
            ShowProtocol ? Protocol : RuleProtocol.Any,
            ShowAddress ? Blank(RemoteAddress) : null,
            ShowPort ? Blank(Port) : null,
            ShowApplication ? Blank(ApplicationPath) : null);

        var validation = FirewallRuleRequestValidator.Validate(request);
        if (!validation.IsValid)
        {
            ErrorText = string.Join(Environment.NewLine, validation.Errors);
            return;
        }

        IsBusy = true;
        try
        {
            var result = _existing is null
                ? await _manager.CreateAsync(validation.Request!)
                : await _manager.UpdateAsync(_existing, validation.Request!);

            if (result.Succeeded) CloseRequested?.Invoke(this, true);
            else ErrorText = result.Message;
        }
        finally
        {
            IsBusy = false;
        }
    }

    private static string? Blank(string value) => string.IsNullOrWhiteSpace(value) ? null : value.Trim();
}
