using Microsoft.Extensions.DependencyInjection;
using NetShield.ViewModels;

namespace NetShield.Services;

public sealed class NavigationService : ObservableObject, INavigationService
{
    private readonly IServiceProvider _services;
    private ObservableObject? _current;

    public NavigationService(IServiceProvider services) => _services = services;

    public ObservableObject? CurrentViewModel
    {
        get => _current;
        private set => SetProperty(ref _current, value);
    }

    public void NavigateTo(Type viewModelType)
    {
        if (_current?.GetType() == viewModelType) return;
        CurrentViewModel = (ObservableObject)_services.GetRequiredService(viewModelType);
    }
}
