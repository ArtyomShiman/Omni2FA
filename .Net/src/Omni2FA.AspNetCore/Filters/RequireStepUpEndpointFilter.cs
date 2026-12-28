using Microsoft.AspNetCore.Http;

namespace Omni2FA.AspNetCore.Filters;

/// <summary>
/// Minimal-API endpoint filter that enforces step-up 2FA before the handler runs. Apply with the
/// <c>RequireStepUp()</c> route extension. On both a group and its endpoint, only the endpoint's applies.
/// </summary>
internal sealed class RequireStepUpEndpointFilter : IEndpointFilter {
    private readonly bool _force;

    public RequireStepUpEndpointFilter(bool force) {
        _force = force;
    }

    public async ValueTask<object?> InvokeAsync(EndpointFilterInvocationContext context, EndpointFilterDelegate next) {
        // Two gates on one request would spend the single-use token twice.
        var isOverridden = !ReferenceEquals(context.HttpContext.GetEndpoint()?.Metadata.GetMetadata<RequireStepUpEndpointFilter>(), this);
        if (isOverridden) {
            return await next(context).ConfigureAwait(false);
        }
        var gate = await StepUpGate.EvaluateAsync(context.HttpContext, _force).ConfigureAwait(false);
        if (gate.IsBlocked) {
            return Results.Json(gate.Error, statusCode: gate.StatusCode);
        }
        return await next(context).ConfigureAwait(false);
    }
}
