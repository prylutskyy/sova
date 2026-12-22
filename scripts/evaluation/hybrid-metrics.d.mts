export interface BinaryMetrics {
  n: number;
  missingPredictions: number;
  tp: number;
  fp: number;
  fn: number;
  tn: number;
  precision: number | null;
  recall: number | null;
  f1: number | null;
  fpr: number | null;
  exactScored: number;
  exactMatches: number;
  exactMatchRate: number | null;
  falseLocksOnSafe: number;
  incorrectLocks: number;
  actionMismatches: number;
}

export interface RoutingStats {
  total: number;
  routedTotal: number;
  localOnlyTotal: number;
  cloudOffloadRate: number | null;
  localResolvedRate: number | null;
  definedThreats: number;
  routedThreats: number;
  missedThreats: string[];
  routingMissRate: number | null;
  definedSafe: number;
  routedSafe: number;
  uncertainTotal: number;
  routedUncertain: number;
}

export interface McNemarResult {
  n: number;
  bothCorrect: number;
  bothWrong: number;
  aOnlyCorrect: number;
  bOnlyCorrect: number;
  discordant: number;
  exactPValue: number;
  chiSquare: number;
  chiSquarePValue: number;
  significantAt05: boolean;
}

export interface CohensKappaResult {
  n: number;
  observedAgreement: number | null;
  expectedAgreement: number | null;
  kappa: number | null;
  interpretation: string;
  labels: string[];
  matrix: Record<string, Record<string, number>>;
}

export interface LatencyStats {
  samples: number;
  meanMs: number | null;
  p50Ms: number | null;
  p95Ms: number | null;
  maxMs: number | null;
}

export interface ECEBin {
  binIndex: number;
  lower: number;
  upper: number;
  count: number;
  avgConfidence: number | null;
  accuracy: number | null;
  gap: number | null;
}

export interface ECEResult {
  n: number;
  numBins: number;
  ece: number | null;
  brierScore: number | null;
  bins: ECEBin[];
}

export function computeBinaryMetrics(rows: any[], field: string): BinaryMetrics;
export function computeRoutingStats(rows: any[]): RoutingStats;
export function mcnemarTest(pairs: Array<{ aCorrect: boolean; bCorrect: boolean }>): McNemarResult;
export function cohensKappa(pairs: Array<[string, string]>): CohensKappaResult;
export function computeLatencyStats(values: Array<number | null | undefined>): LatencyStats;
export function computeECE(samples: Array<{ probability: number; label: 0 | 1 }>, numBins?: number): ECEResult;
