using NetShield.Commands;
using NetShield.Models;
using NetShield.Services;
using NetShield.Utilities;

namespace NetShield.ViewModels;

public sealed class FirewallRulesViewModel : ObservableObject
{
    private readonly IFirewallStateService _state;
    private readonly IFirewallRuleManager _manager;
    private readonly IDialogService _dialogs;
    private IReadOnlyList<ManagedFirewallRule> _rules;
    private ManagedFirewallRule? _selected;
    private string _statusMessage = string.Empty;
    private bool _statusIsError;
    private bool _isBusy;

    public FirewallRulesViewModel(IFirewallStateService state, IFirewallRuleManager manager, IDialogService dialogs)
    {
        _state = state;
        _manager = manager;
        _dialogs = dialogs;
        _rules = state.Rules;
        _state.Changed += (_, _) => OnStateChanged();

        AddRuleCommand = new RelayCommand(() => _dialogs.ShowRuleEditor(AddRuleMode.General));
        EditCommand = new RelayCommand(() => _dialogs.ShowRuleEditor(AddRuleMode.General, Selected), () => Selected is not null && !IsBusy);
        ToggleCommand = new AsyncRelayCommand(ToggleAsync, () => Selected is not null && !IsBusy);
        DeleteCommand = new AsyncRelayCommand(DeleteAsync, () => Selected is not null && !IsBusy);
        DeleteAllCommand = new AsyncRelayCommand(DeleteAllAsync, () => Rules.Count > 0 && !IsBusy);
        RefreshCommand = new AsyncRelayCommand(() => _state.RefreshAsync());
    }

    public IReadOnlyList<ManagedFirewallRule> Rules { get => _rules; private set => SetProperty(ref _rules, value); }
    public ManagedFirewallRule? Selected { get => _selected; set => SetProperty(ref _selected, value); }
    public string StatusMessage { get => _statusMessage; private set => SetProperty(ref _statusMessage, value); }
    public bool StatusIsError { get => _statusIsError; private set => SetProperty(ref _statusIsError, value); }
    public bool IsBusy { get => _isBusy; private set => SetProperty(ref _isBusy, value); }
    public bool CanModify => ElevationHelper.IsElevated;

    public RelayCommand AddRuleCommand { get; }
    public RelayCommand EditCommand { get; }
    public AsyncRelayCommand ToggleCommand { get; }
    public AsyncRelayCommand DeleteCommand { get; }
    public AsyncRelayCommand DeleteAllCommand { get; }
    public AsyncRelayCommand RefreshCommand { get; }

    private void OnStateChanged()
    {
        var selectedName = Selected?.Name;
        Rules = _state.Rules;
        Selected = selectedName is null ? null : Rules.FirstOrDefault(r => r.Name == selectedName);
    }

    private Task ToggleAsync() =>
        RunAsync(() => _manager.SetEnabledAsync(Selected!, !Selected!.IsEnabled));

    private async Task DeleteAsync()
    {
        var rule = Selected!;
        if (!_dialogs.Confirm("Delete rule", $"Delete the NetShield rule '{rule.Name}'?\n\nTraffic it was blocking or allowing will be handled by Windows' other rules again."))
            return;
        await RunAsync(() => _manager.DeleteAsync(rule));
    }

    private async Task DeleteAllAsync()
    {
        if (!_dialogs.Confirm("Remove all NetShield rules",
                $"This removes all {Rules.Count} rule(s) created by NetShield. Other Windows Firewall rules are not touched.\n\nContinue?"))
            return;
        await RunAsync(() => _manager.DeleteAllAsync());
    }

    private async Task RunAsync(Func<Task<OperationResult>> action)
    {
        IsBusy = true;
        try
        {
            var result = await action();
            StatusMessage = result.Message;
            StatusIsError = !result.Succeeded;
        }
        finally
        {
            IsBusy = false;
        }
    }
}
