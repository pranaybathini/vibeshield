import { Ratelimit } from '@upstash/ratelimit';
import { Redis } from '@upstash/redis';

const redis = Redis.fromEnv();

export const aiLimiter = new Ratelimit({
  redis,
  limiter: Ratelimit.slidingWindow(5, '1 m'),
  prefix: 'ratelimit:ai',
});

export const contactLimiter = new Ratelimit({
  redis,
  limiter: Ratelimit.fixedWindow(3, '10 m'),
  prefix: 'ratelimit:contact',
});
