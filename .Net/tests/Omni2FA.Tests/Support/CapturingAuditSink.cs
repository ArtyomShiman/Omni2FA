using System.Collections.Concurrent;
using Omni2FA.Core.Audit;
using Omni2FA.Core.Services.Interfaces;

namespace Omni2FA.Tests.Support;

public class CapturingAuditSink : IOmni2FaAuditSink {
    public ConcurrentQueue<Omni2FaAuditEvent> Events { get; } = new();

    public Task RecordAsync(Omni2FaAuditEvent auditEvent, CancellationToken cancellationToken = default) {
        Events.Enqueue(auditEvent);
        return Task.CompletedTask;
    }
}
