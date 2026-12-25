#pragma once

#include "app/ui/theme.hpp"
#include <imgui.h>
#include <string>

namespace regix::ui::widgets {

// Smooth per-widget hover interpolation (0..1) for fluid motion effects.
float AnimateHover(const char* id, bool hovered, float speed = 11.0f);

// Delayed, theme-aware, rounded tooltip that appears ONLY after hovering for `delaySec` (default 1.0s)
// with a smooth fade-in + subtle upward drift. Never pops instantly!
void SmartTooltip(const char* id, bool itemHovered, const char* text, const Palette& p, float delaySec = 1.0f);

// Motion-Primitives-style animated Dark / Light theme pill toggle.
bool AnimatedThemeToggle(const char* id, ThemeController& theme, float width = 66.0f, float height = 32.0f);

// Rounded gradient card background with soft shadow & bilinear corner-rounded gradient.
void DrawRoundedGradientCard(
    ImDrawList* dl, ImVec2 p0, ImVec2 p1, float rounding,
    ImU32 colTL, ImU32 colTR, ImU32 colBR, ImU32 colBL,
    const Palette* shadowPalette = nullptr);

void DrawRadialGlow(ImDrawList* dl, ImVec2 center, float radius, ImU32 color, int rings = 14);

// Animated sweeping radar arc (smooth rotating motion graphic for telemetry panel).
void DrawRadarSweep(ImDrawList* dl, ImVec2 center, float radius, float animTime, ImU32 accentCol, bool active);

// Crisp vector REGIX hexagonal shield logo mark (used alongside/fallback to embedded icon texture).
void DrawRegixLogoMark(ImDrawList* dl, ImVec2 pos, float size, const Palette& p);

// Signature dot-matrix LED digits.
float MeasureDotMatrixText(const char* text, float height);
void DrawDotMatrixText(ImDrawList* dl, ImVec2 pos, const char* text, float height, ImU32 color);

// Pill badge with crisp rounded corners.
ImVec2 DrawPillBadge(ImDrawList* dl, ImVec2 pos, const char* text, ImU32 bgCol, ImU32 fgCol, float padX = 10.0f, float padY = 3.0f);

// Data visualization micro-widgets
void DrawDottedEqualizer(ImDrawList* dl, ImVec2 p0, ImVec2 p1, int score01to100, float animTime, ImU32 col);
void DrawWaveform(ImDrawList* dl, ImVec2 p0, ImVec2 p1, int riskScore, float animTime, ImU32 lineCol, ImU32 dotCol);
void DrawRadialDotRing(ImDrawList* dl, ImVec2 center, float radius, const Palette& p, float ratio, float animTime);
void DrawPulseConcentric(ImDrawList* dl, ImVec2 center, float maxRadius, float animTime, bool active);
void DrawSteppedChart(ImDrawList* dl, ImVec2 p0, ImVec2 p1, ImU32 lineCol, ImU32 fillCol, ImU32 dotCol);
void DrawArcGauge(ImDrawList* dl, ImVec2 center, float radius, float value01, ImU32 trackCol, ImU32 activeCol, ImU32 dotCol);
void DrawGoldWaves(ImDrawList* dl, ImVec2 p0, ImVec2 p1, float animTime, ImU32 lineCol, ImU32 dotCol);

// Animated pill nav button with smooth hover highlight & optional delayed 1s tooltip.
bool PillNavButton(const char* label, const char* badge, bool active, const Palette& p,
                   ImU32 badgeBg, ImU32 badgeFg, const char* tooltipText = nullptr, float height = 38.0f);

// Animated pill action button with hover lift/border glow & optional delayed 1s tooltip.
bool ActionPillButton(const char* label, const Palette& p, bool primary,
                      const char* tooltipText = nullptr, float height = 32.0f);

} // namespace regix::ui::widgets
