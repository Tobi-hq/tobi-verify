import type {
  CriticLLMProvider,
  CriticLLMRequest,
  CriticLLMResponse,
  ModelFamily,
  RoutingDecision,
  VerificationTier,
} from '../types/index.js';

/**
 * Detects the underlying vendor/model family from a model identifier string.
 */
export function detectModelFamily(modelName?: string): ModelFamily {
  if (!modelName) return 'other';
  const lower = modelName.toLowerCase();
  if (lower.includes('claude') || lower.includes('anthropic')) {
    return 'anthropic';
  }
  if (
    lower.includes('gpt-') ||
    lower.includes('gpt4') ||
    lower.includes('openai') ||
    lower.includes('codex') ||
    /\bo[134](-|$)/.test(lower)
  ) {
    return 'openai';
  }
  if (lower.includes('gemini') || lower.includes('google') || lower.includes('palm')) {
    return 'google';
  }
  if (lower.includes('deepseek')) {
    return 'deepseek';
  }
  return 'other';
}

/**
 * Computes the maximum critic spend budget per DESIGN.md Section 5:
 * - fast: $0
 * - standard: <= 15% of builder_cost_usd, capped at $0.15
 * - milestone: <= 25% of builder_cost_usd, capped at $0.50
 */
export function computeCriticBudgetCap(
  tier: VerificationTier,
  builderCostUsd?: number,
): number {
  if (tier === 'fast') return 0;
  if (tier === 'standard') {
    if (builderCostUsd !== undefined && Number.isFinite(builderCostUsd)) {
      return Math.min(Math.max(0, builderCostUsd) * 0.15, 0.15);
    }
    return 0.15;
  }
  if (builderCostUsd !== undefined && Number.isFinite(builderCostUsd)) {
    return Math.min(Math.max(0, builderCostUsd) * 0.25, 0.5);
  }
  return 0.5;
}

/**
 * Enforces hard concurrency-safe cost circuit breaking across parallel specialists,
 * Stage 1, Stage 2, and repair calls using upfront reservation + settlement.
 */
export class CostCircuitBreaker {
  readonly budgetCapUsd: number;
  private spent = 0;
  private reserved = 0;
  private readonly reservations = new Map<string, number>();
  private seq = 0;
  private tripped = false;

  constructor(budgetCapUsd: number) {
    this.budgetCapUsd = Math.max(0, budgetCapUsd);
  }

  get spentUsd(): number {
    return this.spent;
  }

  get reservedUsd(): number {
    return this.reserved;
  }

  get isTripped(): boolean {
    return this.tripped;
  }

  remainingUsd(): number {
    return Math.max(0, this.budgetCapUsd - (this.spent + this.reserved));
  }

  canSpend(estimatedCostUsd = 0): boolean {
    if (this.tripped) return false;
    const amount = Math.max(0, estimatedCostUsd);
    if (this.budgetCapUsd === 0) return amount === 0;
    return this.spent + this.reserved + amount <= this.budgetCapUsd + 1e-9;
  }

  /**
   * Synchronously reserves `estimatedCostUsd` before an async LLM call starts
   * so concurrent `Promise.all` specialists cannot collectively overshoot `budgetCapUsd`.
   */
  reserve(estimatedCostUsd: number): {
    granted: boolean;
    reservationId: string;
    reservedUsd: number;
  } {
    const amount = Math.max(0, estimatedCostUsd);
    if (this.tripped) {
      return { granted: false, reservationId: '', reservedUsd: 0 };
    }
    if (this.budgetCapUsd === 0 && amount > 0) {
      this.tripped = true;
      return { granted: false, reservationId: '', reservedUsd: 0 };
    }
    if (this.spent + this.reserved + amount > this.budgetCapUsd + 1e-9) {
      this.tripped = true;
      return { granted: false, reservationId: '', reservedUsd: 0 };
    }
    const reservationId = `res-${++this.seq}`;
    this.reservations.set(reservationId, amount);
    this.reserved += amount;
    return { granted: true, reservationId, reservedUsd: amount };
  }

  /**
   * Settles a prior reservation with the actual incurred cost.
   */
  settle(
    reservationId: string,
    actualCostUsd: number,
  ): { allowed: boolean; tripped: boolean } {
    const prev = this.reservations.get(reservationId);
    if (prev !== undefined) {
      this.reservations.delete(reservationId);
      this.reserved = Math.max(0, this.reserved - prev);
    }
    this.spent += Math.max(0, actualCostUsd);
    if (this.spent > this.budgetCapUsd + 1e-9) {
      this.tripped = true;
      return { allowed: false, tripped: true };
    }
    return { allowed: true, tripped: false };
  }

  /**
   * Releases an unused reservation (e.g. if the provider call threw before completing).
   */
  release(reservationId: string): void {
    const prev = this.reservations.get(reservationId);
    if (prev !== undefined) {
      this.reservations.delete(reservationId);
      this.reserved = Math.max(0, this.reserved - prev);
    }
  }

  record(costUsd: number): { allowed: boolean; tripped: boolean } {
    this.spent += Math.max(0, costUsd);
    if (this.spent > this.budgetCapUsd + 1e-9) {
      this.tripped = true;
      return { allowed: false, tripped: true };
    }
    return { allowed: true, tripped: false };
  }
}

export interface CriticExecutionPlan {
  provider: CriticLLMProvider | null;
  selectedModel: string | null;
  diversity: 'cross_family' | 'same_family' | 'none';
  routingCeiling: RoutingDecision;
  singleProviderFallback: boolean;
  reason?: string;
}

/**
 * Selects a Critic provider enforcing DESIGN.md Section 5 Single-Provider (1-Key BYOK)
 * Graceful Degradation:
 * - Prefers a cross-family provider when available (`diversity: 'cross_family'`).
 * - When only same-family provider(s) exist, NEVER downgrades to a weak toy model;
 *   keeps the highest-capability provider, sets `diversity: 'same_family'`, and caps
 *   routing at `human_spot_check` unless a `hard_gate` witness is present.
 */
export function selectCriticExecutionPlan(opts: {
  builderModel?: string;
  providers: CriticLLMProvider[];
  hasHardGateWitness?: boolean;
}): CriticExecutionPlan {
  const providers = opts.providers.filter(Boolean);
  if (providers.length === 0) {
    return {
      provider: null,
      selectedModel: null,
      diversity: 'none',
      routingCeiling: 'human_required',
      singleProviderFallback: false,
      reason: 'No critic LLM provider configured',
    };
  }

  const builderFamily = detectModelFamily(opts.builderModel);
  const crossFamily = providers.find((p) => {
    const fam = p.family !== 'other' ? p.family : detectModelFamily(p.defaultModel);
    return builderFamily !== 'other' ? fam !== builderFamily : fam !== 'other';
  });

  if (crossFamily) {
    return {
      provider: crossFamily,
      selectedModel: crossFamily.defaultModel,
      diversity: 'cross_family',
      routingCeiling: 'auto_promote',
      singleProviderFallback: false,
    };
  }

  // Single-provider BYOK fallback: keep primary capable model, enforce same_family ceiling
  const primary = providers[0]!;
  return {
    provider: primary,
    selectedModel: primary.defaultModel,
    diversity: 'same_family',
    routingCeiling: opts.hasHardGateWitness ? 'auto_promote' : 'human_spot_check',
    singleProviderFallback: true,
    reason:
      'Single-provider BYOK fallback: kept full-capability model with Task-first->Diff + executable falsification',
  };
}

export interface MockCriticProviderOptions {
  name?: string;
  defaultModel?: string;
  family?: ModelFamily;
  costPerCallUsd?: number;
  handler?: (
    req: CriticLLMRequest,
  ) => Promise<Partial<CriticLLMResponse> | string> | Partial<CriticLLMResponse> | string;
  responses?: Partial<Record<CriticLLMRequest['stage'], string>>;
}

/**
 * Deterministic mock/test CriticLLMProvider that records every incoming request
 * for strict Stage 1 diff-blindness and zero-CoT auditing.
 */
export class MockCriticProvider implements CriticLLMProvider {
  readonly name: string;
  readonly defaultModel: string;
  readonly family: ModelFamily;
  readonly estimatedCostPerCallUsd: number;
  readonly recordedRequests: CriticLLMRequest[] = [];
  private readonly costPerCallUsd: number;
  private readonly handler?: MockCriticProviderOptions['handler'];
  private readonly responses?: MockCriticProviderOptions['responses'];

  constructor(opts?: MockCriticProviderOptions) {
    this.name = opts?.name ?? 'mock-critic';
    this.defaultModel = opts?.defaultModel ?? 'claude-sonnet-5.5';
    this.family = opts?.family ?? detectModelFamily(this.defaultModel);
    this.costPerCallUsd = opts?.costPerCallUsd ?? 0.01;
    this.estimatedCostPerCallUsd = this.costPerCallUsd;
    this.handler = opts?.handler;
    this.responses = opts?.responses;
  }

  async complete(req: CriticLLMRequest): Promise<CriticLLMResponse> {
    this.recordedRequests.push(req);

    if (this.handler) {
      const out = await this.handler(req);
      if (typeof out === 'string') {
        return {
          content: out,
          model: req.model ?? this.defaultModel,
          family: this.family,
          cost_usd: this.costPerCallUsd,
        };
      }
      return {
        content: out.content ?? '[]',
        model: out.model ?? req.model ?? this.defaultModel,
        family: out.family ?? this.family,
        cost_usd: out.cost_usd ?? this.costPerCallUsd,
        tokens_in: out.tokens_in,
        tokens_out: out.tokens_out,
      };
    }

    const mapped = this.responses?.[req.stage];
    return {
      content: mapped ?? '[]',
      model: req.model ?? this.defaultModel,
      family: this.family,
      cost_usd: this.costPerCallUsd,
    };
  }
}

export interface HttpCriticProviderOptions {
  name?: string;
  family: ModelFamily;
  defaultModel: string;
  apiKey?: string;
  baseUrl?: string;
  timeoutMs?: number;
  estimatedCostPerCallUsd?: number;
}

/**
 * Real HTTP LLM provider scaffolding for Anthropic / OpenAI / DeepSeek / Google APIs.
 * Fails explicitly when API key is missing or outbound network is unavailable.
 */
export class HttpCriticProvider implements CriticLLMProvider {
  readonly name: string;
  readonly family: ModelFamily;
  readonly defaultModel: string;
  readonly estimatedCostPerCallUsd: number;
  private readonly apiKey?: string;
  private readonly baseUrl: string;
  private readonly timeoutMs: number;

  constructor(opts: HttpCriticProviderOptions) {
    this.name = opts.name ?? `http-${opts.family}`;
    this.family = opts.family;
    this.defaultModel = opts.defaultModel;
    this.estimatedCostPerCallUsd =
      opts.estimatedCostPerCallUsd !== undefined &&
      Number.isFinite(opts.estimatedCostPerCallUsd) &&
      opts.estimatedCostPerCallUsd > 0
        ? opts.estimatedCostPerCallUsd
        : 0.005;
    this.apiKey = opts.apiKey;
    this.timeoutMs = opts.timeoutMs ?? 20_000;
    this.baseUrl =
      opts.baseUrl ??
      (opts.family === 'anthropic'
        ? 'https://api.anthropic.com/v1/messages'
        : opts.family === 'deepseek'
          ? 'https://api.deepseek.com/v1/chat/completions'
          : opts.family === 'google'
            ? 'https://generativelanguage.googleapis.com/v1beta'
            : 'https://api.openai.com/v1/chat/completions');
  }

  async complete(req: CriticLLMRequest): Promise<CriticLLMResponse> {
    if (!this.apiKey) {
      throw new Error(
        `HttpCriticProvider (${this.name}) cannot execute without an API key`,
      );
    }

    const model = req.model ?? this.defaultModel;
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeoutMs);

    try {
      const isAnthropic = this.family === 'anthropic';
      const headers: Record<string, string> = isAnthropic
        ? {
            'content-type': 'application/json',
            'x-api-key': this.apiKey,
            'anthropic-version': '2023-06-01',
          }
        : {
            'content-type': 'application/json',
            authorization: `Bearer ${this.apiKey}`,
          };

      const body = isAnthropic
        ? {
            model,
            max_tokens: req.max_tokens ?? 2048,
            temperature: req.temperature ?? 0,
            system: req.system_prompt,
            messages: [{ role: 'user', content: req.user_prompt }],
          }
        : {
            model,
            max_tokens: req.max_tokens ?? 2048,
            temperature: req.temperature ?? 0,
            messages: [
              { role: 'system', content: req.system_prompt },
              { role: 'user', content: req.user_prompt },
            ],
          };

      const resp = await fetch(this.baseUrl, {
        method: 'POST',
        headers,
        body: JSON.stringify(body),
        signal: controller.signal,
      });

      if (!resp.ok) {
        const text = await resp.text().catch(() => '');
        throw new Error(`HTTP ${resp.status} from ${this.name}: ${text.slice(0, 300)}`);
      }

      const json = (await resp.json()) as Record<string, unknown>;
      let content = '';
      if (isAnthropic && Array.isArray(json.content)) {
        const first = json.content[0] as { text?: string } | undefined;
        content = first?.text ?? '';
      } else if (Array.isArray(json.choices)) {
        const first = json.choices[0] as { message?: { content?: string } } | undefined;
        content = first?.message?.content ?? '';
      }

      const usage = (json.usage ?? {}) as Record<string, number>;
      const tokensIn = usage.input_tokens ?? usage.prompt_tokens ?? 0;
      const tokensOut = usage.output_tokens ?? usage.completion_tokens ?? 0;
      const estimatedCost = (tokensIn * 3 + tokensOut * 15) / 1_000_000;

      return {
        content,
        model,
        family: this.family,
        cost_usd: estimatedCost,
        tokens_in: tokensIn,
        tokens_out: tokensOut,
      };
    } finally {
      clearTimeout(timer);
    }
  }
}
