using System.Collections.Concurrent;
using Omni2FA.Core.Dtos;
using Omni2FA.Core.Services.Interfaces;

namespace Omni2FA.Tests.Support;

public class CapturingEmailSender : IEmailSender {
    public ConcurrentQueue<EmailMessage> Sent { get; } = new();

    public Task SendAsync(EmailMessage message, CancellationToken cancellationToken = default) {
        Sent.Enqueue(message);
        return Task.CompletedTask;
    }
}
