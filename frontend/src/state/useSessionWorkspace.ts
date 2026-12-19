import { useCallback, useEffect, useRef, useState } from "react";
import {
  budgetStatus,
  evidenceDiffsList,
  evidenceList,
  findingsList,
  sessionHistory,
  sessionProfileGet,
} from "../lib/ipc";
import type {
  BudgetStatus,
  EvidenceCapture,
  EvidenceDiff,
  FindingSummary,
  SessionProfile,
  TimelineItem,
} from "../lib/types";

/**
 * Owns the per-session workspace projection (history, Scope & ROE profile,
 * evidence, diffs, findings, budget) and the refresh paths used after tool
 * actions. Keeps session-scoped async results from leaking across switches.
 */
export function useSessionWorkspace(
  activeSession: string | null,
  initialize: () => Promise<void>,
) {
  const [findings, setFindings] = useState<FindingSummary[]>([]);
  const [profile, setProfile] = useState<SessionProfile | null>(null);
  const [evidence, setEvidence] = useState<EvidenceCapture[]>([]);
  const [diffs, setDiffs] = useState<EvidenceDiff[]>([]);
  const [messages, setMessages] = useState<TimelineItem[]>([]);
  const [budget, setBudget] = useState<BudgetStatus | null>(null);
  const activeSessionRef = useRef<string | null>(activeSession);
  activeSessionRef.current = activeSession;

  const refreshWorkspaceArtifacts = useCallback(async (sessionId: string) => {
    const [nextProfile, nextEvidence, nextDiffs, nextFindings, nextBudget] = await Promise.all([
      sessionProfileGet(sessionId).catch(() => null),
      evidenceList(sessionId, 50).catch(() => []),
      evidenceDiffsList(sessionId, 30).catch(() => []),
      findingsList(sessionId).catch(() => []),
      budgetStatus(sessionId).catch(() => null),
    ]);
    if (activeSessionRef.current !== sessionId) return;
    if (nextProfile) setProfile(nextProfile);
    setEvidence(nextEvidence);
    setDiffs(nextDiffs);
    setFindings(nextFindings);
    if (nextBudget) setBudget(nextBudget);
  }, []);

  const refreshSessionWorkspace = useCallback(
    async (sessionId: string) => {
      const [nextProfile, nextEvidence, nextDiffs, nextFindings, nextHistory, nextBudget] =
        await Promise.all([
          sessionProfileGet(sessionId).catch(() => null),
          evidenceList(sessionId, 50).catch(() => []),
          evidenceDiffsList(sessionId, 30).catch(() => []),
          findingsList(sessionId).catch(() => []),
          sessionHistory(sessionId).catch(() => null),
          budgetStatus(sessionId).catch(() => null),
        ]);
      if (activeSessionRef.current !== sessionId) return;
      setProfile(nextProfile);
      setEvidence(nextEvidence);
      setDiffs(nextDiffs);
      setFindings(nextFindings);
      if (nextHistory) setMessages(nextHistory);
      if (nextBudget) setBudget(nextBudget);
      void initialize();
    },
    [initialize],
  );

  useEffect(() => {
    let active = true;
    if (!activeSession) {
      setMessages([]);
      setFindings([]);
      setProfile(null);
      setEvidence([]);
      setDiffs([]);
      setBudget(null);
      return;
    }
    setBudget(null);
    void Promise.all([
      sessionHistory(activeSession).catch(() => []),
      sessionProfileGet(activeSession).catch(() => null),
      evidenceList(activeSession, 50).catch(() => []),
      evidenceDiffsList(activeSession, 30).catch(() => []),
      findingsList(activeSession).catch(() => []),
      budgetStatus(activeSession).catch(() => null),
    ]).then(([history, nextProfile, captures, diffRows, nextFindings, nextBudget]) => {
      if (!active) return;
      setMessages(history);
      setProfile(nextProfile);
      setEvidence(captures);
      setDiffs(diffRows);
      setFindings(nextFindings);
      if (nextBudget) setBudget(nextBudget);
    });
    return () => {
      active = false;
    };
  }, [activeSession]);

  return {
    findings,
    setFindings,
    profile,
    setProfile,
    evidence,
    setEvidence,
    diffs,
    setDiffs,
    messages,
    setMessages,
    budget,
    setBudget,
    refreshWorkspaceArtifacts,
    refreshSessionWorkspace,
  };
}
