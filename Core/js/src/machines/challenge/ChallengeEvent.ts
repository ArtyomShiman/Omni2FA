import type { ChallengeResumeState } from './ChallengeResumeState';

/** Events accepted by <see cref="createChallengeMachine"/>. */
export type ChallengeEvent =
    | { type: 'pick'; methodId: string }
    | { type: 'submit'; code: string }
    | { type: 'setRememberBrowser'; value: boolean }
    | { type: 'resend' }
    | { type: 'useRecoveryCode'; code: string }
    | { type: 'resume'; state: ChallengeResumeState }
    | { type: 'reset' };
