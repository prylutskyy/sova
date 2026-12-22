import { LLMProviderType } from '../../core/secure-key-store';

export interface CloudVerificationRequest {
  provider: LLMProviderType;
  sanitizedPrompt: string;
  apiKey: string;
  model?: string;
  customBaseUrl?: string;
  timeoutMs?: number;
  signal?: AbortSignal;
}

export type DecisionCascadeStage =
  | 'gemini_decisions'
  | 'cascade: gemini_decisions → groq'
  | 'gray_zone → groq'
  | 'safety_fallback → groq'
  | 'safety_fallback → local';

export interface DecisionTelemetry {
  isThreat: number;
  personalDataRisk: number;
  publicSafetyRisk: number;
  choice: string;
  choiceConfidence: number;
  topProbabilities: Array<{ label: string; probability: number }>;
  severityScore: number;
  severityProbabilities?: Record<string, number>;
  ambiguousGrayZone?: boolean;
  safetyFallback?: boolean;
  cascadeStage: DecisionCascadeStage;
  classificationLatencyMs?: number;
  xaiLatencyMs?: number;
  xaiModelUsed?: string;
  xaiProvider?: LLMProviderType;
}

export interface CloudVerificationResponse {
  tokenUsage?: { input: number; output: number; total: number };
  isScam: boolean;
  confidence: number;
  scamType?: string;
  reasoning: string;
  rawResponse?: string;
  latencyMs: number;
  provider: LLMProviderType;
  modelUsed: string;
  requestMessages?: { role: string; content: string }[];
  decisionProbabilities?: DecisionTelemetry;
}

export interface CloudTextGenerationRequest {
  provider: LLMProviderType;
  userPrompt: string;
  systemPrompt?: string;
  apiKey: string;
  model?: string;
  customBaseUrl?: string;
  temperature?: number;
  timeoutMs?: number;
  signal?: AbortSignal;
}

export interface CloudTextGenerationResponse {
  text: string;
  latencyMs: number;
  provider: LLMProviderType;
  modelUsed: string;
}

export interface ModelInfo {
  id: string;
  label: string;
  description?: string;
}

export interface ICloudLLMDriver {
  verifyThreat(request: CloudVerificationRequest): Promise<CloudVerificationResponse>;
  generateText?(request: CloudTextGenerationRequest): Promise<CloudTextGenerationResponse>;
  listModels?(apiKey: string, customBaseUrl?: string): Promise<ModelInfo[]>;
}
