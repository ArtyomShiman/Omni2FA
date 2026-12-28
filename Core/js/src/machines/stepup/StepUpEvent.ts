/** Events accepted by {@link createStepUpMachine}. */
export type StepUpEvent =
    | { type: 'pick'; methodId: string }
    | { type: 'submit'; code: string }
    | { type: 'setRememberBrowser'; value: boolean }
    | { type: 'resend' }
    | { type: 'reset' };
