import type { Bindings } from './env.ts';

export interface SentEmail {
	to: string;
	from: string;
	subject: string;
	text: string;
}

export function createFakeEmail(): { binding: NonNullable<Bindings['EMAIL']>; sent: SentEmail[] } {
	const sent: SentEmail[] = [];
	return {
		sent,
		binding: {
			send: (message: unknown) => {
				sent.push(message as SentEmail);
				return Promise.resolve({ messageId: `fake-${sent.length}` });
			}
		}
	};
}
