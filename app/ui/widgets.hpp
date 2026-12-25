#pragma once

#include "app/ui/theme.hpp"
#include <imgui.h>
#include <string>

namespace regix::ui::widgets {

// Motion-Primitives-style animated Dark / Light theme pill toggle.
// Returns true when clicked. Uses spring-physics thumb travel + squash/stretch + Sun->Moon morph.
bool AnimatedThemeToggle(const char* id, ThemeController& theme, float width = 66.0f, float height = 32.0f);

// Rounded gradient card background drawn inside draw list with soft shadow & clipped corner rounding.
void DrawRoundedGradientCard(
    ImDrawList* dl,
    ImVec2 p0,
    ImVec2 p1,
    float rounding,
    ImU32 colTL,
    ImU32 colTR,
    ImU32 colBR,
    ImU32 colBL,
    const Palette* shadowPalette = nullptr);

// Radial soft glow (concentric translucent circles for smooth DX11 gradient bloom without shaders).
void DrawRadialGlow(ImDrawList* dl, ImVec2 center, float radius, ImU32 color, int rings = 14);

// Signature dot-matrix LED digits (matching reference image: "106", "80", "86", "118", "79", "24").
float MeasureDotMatrixText(const char* text, float height);
void DrawDotMatrixText(ImDrawList* dl, ImVec2 pos, const char* text, float height, ImU32 color);

// Pill badge with crisp text (e.g. "Total", "Safe", "Critical", "NOW", "4 high").
ImVec2 DrawPillBadge(ImDrawList* dl, ImVec2 pos, const char* text, ImU32 bgCol, ImU32 fgCol, float padX = 10.0f, float padY = 3.0f);

// Dotted vertical equalizer bar chart (inside green Integrity Score card).
void DrawDottedEqualizer(ImDrawList* dl, ImVec2 p0, ImVec2 p1, int score01to100, float animTime, ImU32 col);

// Waveform sparkline (inside coral/steel Risk Pulse card).
void DrawWaveform(ImDrawList* dl, ImVec2 p0, ImVec2 p1, int riskScore, float animTime, ImU32 lineCol, ImU32 dotCol);

// Concentric colored dot radar ring (matching Respiratory Rate card).
void DrawRadialDotRing(ImDrawList* dl, ImVec2 center, float radius, const Palette& p, float ratio, float animTime);

// Pink concentric live telemetry pulse tile.
void DrawPulseConcentric(ImDrawList* dl, ImVec2 center, float maxRadius, float animTime, bool active);

// Stepped metric chart (matching HRV Balance card).
void DrawSteppedChart(ImDrawList* dl, ImVec2 p0, ImVec2 p1, ImU32 lineCol, ImU32 fillCol, ImU32 dotCol);

// Semicircle arc gauge (matching Inflammation card).
void DrawArcGauge(ImDrawList* dl, ImVec2 center, float radius, float value01, ImU32 trackCol, ImU32 activeCol, ImU32 dotCol);

// Sine wave ribbon (matching Blood Oxygen gold card).
void DrawGoldWaves(ImDrawList* dl, ImVec2 p0, ImVec2 p1, float animTime, ImU32 lineCol, ImU32 dotCol);

// Pill nav button matching reference left sidebar (rounded white active pill + right badge).
bool PillNavButton(const char* label, const char* badge, bool active, const Palette& p, ImU32 badgeBg, ImU32 badgeFg, float height = 40.0f);

// Draw crisp dark/light pill action button with optional arrow.
bool ActionPillButton(const char* label, const Palette& p, bool primary, float height = 34.0f);

} // namespace regix::ui::widgets
