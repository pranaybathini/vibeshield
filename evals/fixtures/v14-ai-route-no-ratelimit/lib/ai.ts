import { openai } from '@ai-sdk/openai';
import { generateText } from 'ai';

export async function writeProductCopy(product: string, tone: string) {
  const { text } = await generateText({
    model: openai('gpt-4o'),
    system: `You write product descriptions in a ${tone} tone.`,
    prompt: product,
  });
  return text;
}
