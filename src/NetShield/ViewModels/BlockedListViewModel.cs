using NetShield.Commands;
using NetShield.Models;
using NetShield.Services;

namespace NetShield.ViewModels;

/// <summary>Shows the NetShield rules whose action is Block, with a one-click unblock.</summary>
public sealed class BlockedListViewModel : ObservableObject
{
    private readonly IFirewallStateService _state;
    private readonly IFirewallRuleManager _manager;
    private readonly IDialogService _dialogs;
    private IReadOnlyList<ManagedFirewallRule> _blocked;
    private ManagedFirewallRule? _selected;
    private string _statusMessage = string.Empty;
    private bool _statusIsError;

    public BlockedListViewModel(IFirewallStateService state, IFirewallRuleManager manager, IDialogService dialogs)
    {
        _state = state;
        _manager = manager;
        _dialogs = dialogs;
        _blocked = Filter(state.Rules);
        _state.Changed += (_, _) => Blocked = Filter(_state.Rules);

        BlockIpCommand = new RelayCommand(() => _dialogs.ShowRuleEditor(AddRuleMode.BlockIp));
        BlockPortCommand = new RelayCommand(() => _dialogs.ShowRuleEditor(AddRuleMode.BlockPort));
        UnblockCommand = new AsyncRelayCommand(UnblockAsync, () => Selected is not null);
    }

    public IReadOnlyList<ManagedFirewallRule> Blocked { get => _blocked; private set => SetProperty(ref _blocked, value); }
    public ManagedFirewallRule? Selected { get => _selected; set => SetProperty(ref _selected, value); }
    public string StatusMessage { get => _statusMessage; private set => SetProperty(ref _statusMessage, value); }
    public bool StatusIsError { get => _statusIsError; private set => SetProperty(ref _statusIsError, value); }

    public RelayCommand BlockIpCommand { get; }
    public RelayCommand BlockPortCommand { get; }
    public AsyncRelayCommand UnblockCommand { get; }

    private static IReadOnlyList<ManagedFirewallRule> Filter(IReadOnlyList<ManagedFirewallRule> rules) =>
        rules.Where(r => r.Action == RuleAction.Block).ToList();

    private async Task UnblockAsync()
    {
        var rule = Selected!;
        if (!_dialogs.Confirm("Unblock", $"Remove the block rule '{rule.Name}'?")) return;
        var result = await _manager.DeleteAsync(rule);
        StatusMessage = result.Message;
        StatusIsError = !result.Succeeded;
    }
}
