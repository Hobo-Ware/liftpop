import type { Bindings } from './env.ts';

export interface EmailMessage {
	to: string;
	subject: string;
	text: string;
}

export type EmailSender = (message: EmailMessage) => Promise<void>;

export function createEmailSender(env: Pick<Bindings, 'EMAIL' | 'EMAIL_FROM'>): EmailSender | null {
	const { EMAIL, EMAIL_FROM } = env;
	if (!EMAIL || !EMAIL_FROM) return null;
	return async ({ to, subject, text }) => {
		await EMAIL.send({ to, from: EMAIL_FROM, subject, text });
	};
}
