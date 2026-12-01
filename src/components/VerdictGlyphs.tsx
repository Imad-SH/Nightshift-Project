/**
 * The verdict icons: plain status symbols whose shape carries the meaning, like signage (octagon:
 * danger, diamond: caution, slashed circle: blocked, seal: cleared), so they read without the colour
 * too. Phosphor's duotone weight: a light fill of the verdict colour under a crisp outline.
 * Same props as a lucide icon (size, className; strokeWidth is accepted and ignored); the colour
 * comes from currentColor. Decorative: the verdict's name is always written next to them.
 */
import { WarningOctagon, WarningDiamond, Prohibit, SealCheck, Question, WarningCircle, CircleNotch } from '@phosphor-icons/react';

type GlyphProps = { size?: number; strokeWidth?: number; className?: string };

/** Malicious: octagon, danger */
export const MaliciousGlyph = ({ size, className }: GlyphProps) => <WarningOctagon size={size} weight="duotone" className={className} aria-hidden="true" />;

/** Suspicious: diamond, caution */
export const SuspiciousGlyph = ({ size, className }: GlyphProps) => <WarningDiamond size={size} weight="duotone" className={className} aria-hidden="true" />;

/** Already Blocked: slashed circle, blocked */
export const BlockedGlyph = ({ size, className }: GlyphProps) => <Prohibit size={size} weight="duotone" className={className} aria-hidden="true" />;

/** False Positive: verified seal, cleared */
export const ClearedGlyph = ({ size, className }: GlyphProps) => <SealCheck size={size} weight="duotone" className={className} aria-hidden="true" />;

/** Any other verdict name */
export const OtherVerdictGlyph = ({ size, className }: GlyphProps) => <Question size={size} weight="duotone" className={className} aria-hidden="true" />;

/** The analysis failed (alert cards): a circle, unlike the Malicious octagon */
export const FailedGlyph = ({ size, className }: GlyphProps) => <WarningCircle size={size} weight="duotone" className={className} aria-hidden="true" />;

/** The analysis is running (alert cards; spun by the caller) */
export const RunningGlyph = ({ size, className }: GlyphProps) => <CircleNotch size={size} weight="bold" className={className} aria-hidden="true" />;
