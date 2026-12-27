using System.Globalization;
using System.Threading.RateLimiting;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Omni2FA.AspNetCore.Internal;
using Omni2FA.Core.Audit;
using Omni2FA.Core.Dtos;
using Omni2FA.Core.Errors;
using Omni2FA.Core.Services.Interfaces;

namespace Omni2FA.AspNetCore.Filters;

/// <summary>Per-IP limit. Behind a proxy the host must configure forwarded headers.</summary>
internal sealed class RateLimitFilter : IEndpointFilter {
    public async ValueTask<object?> InvokeAsync(EndpointFilterInvocationContext context, EndpointFilterDelegate next) {
        var http = context.HttpContext;
        var limiter = http.RequestServices.GetRequiredService<Omni2FaRateLimiter>();
        if (!limiter.Enabled) {
            return await next(context).ConfigureAwait(false);
        }

        var partitionKey = ClientAddressKey.For(http.Connection.RemoteIpAddress);
        using var lease = limiter.Acquire(partitionKey);
        if (lease.IsAcquired) {
            return await next(context).ConfigureAwait(false);
        }

        if (lease.TryGetMetadata(MetadataName.RetryAfter, out var retryAfter)) {
            http.Response.Headers.RetryAfter = ((int)Math.Ceiling(retryAfter.TotalSeconds)).ToString(CultureInfo.InvariantCulture);
        }
        var audit = http.RequestServices.GetRequiredService<IOmni2FaAuditSink>();
        await audit.RecordAsync(new Omni2FaAuditEvent { Type = Omni2FaAuditEventType.RateLimitExceeded, Detail = partitionKey }, http.RequestAborted).ConfigureAwait(false);

        return Results.Json(
            new ErrorResponse { Code = Omni2FaErrorCodes.TooManyAttempts, Message = "Too many attempts. Please wait and try again." },
            statusCode: StatusCodes.Status429TooManyRequests);
    }
}
