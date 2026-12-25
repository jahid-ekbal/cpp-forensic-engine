#include "app/ui/widgets.hpp"

#include <algorithm>
#include <array>
#include <cmath>
#include <cstring>
#include <unordered_map>
#include <vector>

namespace regix::ui::widgets {

namespace {

constexpr float kPi = 3.14159265358979323846f;

struct HoverState {
    float value = 0.0f;
    float hoverTime = 0.0f;
    float tooltipAlpha = 0.0f;
};

std::unordered_map<std::string, HoverState>& GetHoverMap() {
    static std::unordered_map<std::string, HoverState> map;
    return map;
}

const std::uint8_t* GetGlyph5x7(char c) {
    static constexpr std::uint8_t k0[7] = { 0x0E, 0x11, 0x13, 0x15, 0x19, 0x11, 0x0E };
    static constexpr std::uint8_t k1[7] = { 0x04, 0x0C, 0x04, 0x04, 0x04, 0x04, 0x0E };
    static constexpr std::uint8_t k2[7] = { 0x0E, 0x11, 0x01, 0x06, 0x08, 0x10, 0x1F };
    static constexpr std::uint8_t k3[7] = { 0x1E, 0x01, 0x01, 0x0E, 0x01, 0x01, 0x1E };
    static constexpr std::uint8_t k4[7] = { 0x02, 0x06, 0x0A, 0x12, 0x1F, 0x02, 0x02 };
    static constexpr std::uint8_t k5[7] = { 0x1F, 0x10, 0x1E, 0x01, 0x01, 0x11, 0x0E };
    static constexpr std::uint8_t k6[7] = { 0x06, 0x08, 0x10, 0x1E, 0x11, 0x11, 0x0E };
    static constexpr std::uint8_t k7[7] = { 0x1F, 0x01, 0x02, 0x04, 0x08, 0x08, 0x08 };
    static constexpr std::uint8_t k8[7] = { 0x0E, 0x11, 0x11, 0x0E, 0x11, 0x11, 0x0E };
    static constexpr std::uint8_t k9[7] = { 0x0E, 0x11, 0x11, 0x0F, 0x01, 0x02, 0x0C };
    static constexpr std::uint8_t kDot[7]  = { 0x00, 0x00, 0x00, 0x00, 0x00, 0x0C, 0x0C };
    static constexpr std::uint8_t kSlash[7]= { 0x01, 0x02, 0x02, 0x04, 0x08, 0x08, 0x10 };
    static constexpr std::uint8_t kDash[7] = { 0x00, 0x00, 0x00, 0x1F, 0x00, 0x00, 0x00 };
    static constexpr std::uint8_t kColon[7]= { 0x00, 0x0C, 0x0C, 0x00, 0x0C, 0x0C, 0x00 };
    static constexpr std::uint8_t kPct[7]  = { 0x19, 0x1A, 0x02, 0x04, 0x08, 0x0B, 0x13 };
    static constexpr std::uint8_t kSpace[7]= { 0, 0, 0, 0, 0, 0, 0 };

    switch (c) {
        case '0': return k0; case '1': return k1; case '2': return k2; case '3': return k3;
        case '4': return k4; case '5': return k5; case '6': return k6; case '7': return k7;
        case '8': return k8; case '9': return k9; case '.': return kDot; case '/': return kSlash;
        case '-': return kDash; case ':': return kColon; case '%': return kPct;
        default: return kSpace;
    }
}

void DrawRoundedRectGradient(ImDrawList* dl, ImVec2 p0, ImVec2 p1, float r, ImU32 tl, ImU32 tr, ImU32 br, ImU32 bl) {
    const float w = p1.x - p0.x;
    const float h = p1.y - p0.y;
    if (w <= 1.0f || h <= 1.0f) return;

    const ImVec4 cTL = ImGui::ColorConvertU32ToFloat4(tl);
    const ImVec4 cTR = ImGui::ColorConvertU32ToFloat4(tr);
    const ImVec4 cBR = ImGui::ColorConvertU32ToFloat4(br);
    const ImVec4 cBL = ImGui::ColorConvertU32ToFloat4(bl);

    auto lerpC = [](const ImVec4& a, const ImVec4& b, float t) {
        return ImVec4(a.x + (b.x - a.x) * t, a.y + (b.y - a.y) * t, a.z + (b.z - a.z) * t, a.w + (b.w - a.w) * t);
    };

    const int vtxStart = dl->VtxBuffer.Size;
    dl->AddRectFilled(p0, p1, tl, r);
    const int vtxEnd = dl->VtxBuffer.Size;

    for (int i = vtxStart; i < vtxEnd; ++i) {
        ImDrawVert& v = dl->VtxBuffer[i];
        const float u = std::clamp((v.pos.x - p0.x) / w, 0.0f, 1.0f);
        const float vv = std::clamp((v.pos.y - p0.y) / h, 0.0f, 1.0f);
        v.col = ImGui::ColorConvertFloat4ToU32(lerpC(lerpC(cTL, cTR, u), lerpC(cBL, cBR, u), vv));
    }
}

} // namespace

float AnimateHover(const char* id, bool hovered, float speed) {
    auto& st = GetHoverMap()[id ? id : ""];
    const float dt = std::clamp(ImGui::GetIO().DeltaTime, 0.0f, 0.05f);
    const float target = hovered ? 1.0f : 0.0f;
    st.value += (target - st.value) * (1.0f - std::exp(-speed * dt));
    if (std::fabs(st.value - target) < 0.002f) st.value = target;
    return st.value;
}

void SmartTooltip(const char* id, bool itemHovered, const char* text, const Palette& p, float delaySec) {
    if (!text || !*text) return;
    auto& st = GetHoverMap()[std::string("tip_") + (id ? id : text)];
    const float dt = std::clamp(ImGui::GetIO().DeltaTime, 0.0f, 0.05f);

    if (itemHovered) {
        st.hoverTime += dt;
    } else {
        st.hoverTime = 0.0f;
    }

    const float targetAlpha = (st.hoverTime >= delaySec) ? 1.0f : 0.0f;
    const float fadeSpeed = targetAlpha > st.tooltipAlpha ? 9.0f : 14.0f;
    st.tooltipAlpha += (targetAlpha - st.tooltipAlpha) * (1.0f - std::exp(-fadeSpeed * dt));
    if (st.tooltipAlpha < 0.02f) return;

    const float a = std::clamp(st.tooltipAlpha, 0.0f, 1.0f);
    const ImVec2 mouse = ImGui::GetMousePos();
    const ImVec2 pad(12.0f, 8.0f);
    const float wrapW = 280.0f;
    const ImVec2 ts = ImGui::CalcTextSize(text, nullptr, false, wrapW);
    const ImVec2 sz(ts.x + pad.x * 2.0f, ts.y + pad.y * 2.0f);

    const ImGuiViewport* vp = ImGui::GetMainViewport();
    float px = mouse.x + 14.0f;
    float py = mouse.y + 18.0f - a * 5.0f; // subtle rise-in motion
    if (px + sz.x > vp->WorkPos.x + vp->WorkSize.x - 10.0f) px = mouse.x - sz.x - 12.0f;
    if (py + sz.y > vp->WorkPos.y + vp->WorkSize.y - 10.0f) py = mouse.y - sz.y - 10.0f;
    px = std::floor(px);
    py = std::floor(py);

    ImDrawList* fdl = ImGui::GetForegroundDrawList();
    fdl->AddRectFilled(ImVec2(px, py + 4.0f), ImVec2(px + sz.x, py + sz.y + 4.0f),
                       IM_COL32(0, 0, 0, static_cast<int>(a * 48)), 12.0f);
    fdl->AddRectFilled(ImVec2(px, py), ImVec2(px + sz.x, py + sz.y),
                       ToU32(p.darkBtn, a * 0.96f), 12.0f);
    fdl->AddRect(ImVec2(px, py), ImVec2(px + sz.x, py + sz.y),
                 ToU32(p.lime, a * 0.35f), 12.0f, 0, 1.0f);
    fdl->AddText(ImGui::GetFont(), ImGui::GetFontSize(),
                 ImVec2(px + pad.x, py + pad.y),
                 ToU32(p.darkBtnText, a), text, nullptr, wrapW);
}

void DrawRoundedGradientCard(
    ImDrawList* dl, ImVec2 p0, ImVec2 p1, float rounding,
    ImU32 colTL, ImU32 colTR, ImU32 colBR, ImU32 colBL, const Palette* shadowPalette) {
    if (shadowPalette) {
        const ImU32 sh = ToU32(shadowPalette->shadow, 1.0f);
        dl->AddRectFilled(ImVec2(p0.x, p0.y + 4.0f), ImVec2(p1.x, p1.y + 6.0f), sh, rounding + 1.0f);
    }
    DrawRoundedRectGradient(dl, p0, p1, rounding, colTL, colTR, colBR, colBL);
}

void DrawRadialGlow(ImDrawList* dl, ImVec2 center, float radius, ImU32 color, int rings) {
    const ImVec4 base = ImGui::ColorConvertU32ToFloat4(color);
    for (int i = rings; i >= 1; --i) {
        const float frac = static_cast<float>(i) / static_cast<float>(rings);
        const float r = radius * frac;
        const float a = base.w * (1.0f - frac * frac) * 0.24f;
        dl->AddCircleFilled(center, r, ImGui::ColorConvertFloat4ToU32(ImVec4(base.x, base.y, base.z, a)), 48);
    }
}

void DrawRadarSweep(ImDrawList* dl, ImVec2 center, float radius, float animTime, ImU32 accentCol, bool active) {
    const float speed = active ? 2.6f : 0.65f;
    const float baseAng = std::fmod(animTime * speed, 2.0f * kPi);
    const ImVec4 c = ImGui::ColorConvertU32ToFloat4(accentCol);
    constexpr int kTrail = 12;
    for (int i = 0; i < kTrail; ++i) {
        const float a0 = baseAng - static_cast<float>(i) * 0.08f;
        const float a1 = a0 - 0.09f;
        const float alpha = (1.0f - static_cast<float>(i) / kTrail) * (active ? 0.28f : 0.14f);
        dl->PathLineTo(center);
        dl->PathArcTo(center, radius, a1, a0, 4);
        dl->PathFillConvex(ImGui::ColorConvertFloat4ToU32(ImVec4(c.x, c.y, c.z, alpha)));
    }
    const ImVec2 tip(center.x + std::cos(baseAng) * radius, center.y + std::sin(baseAng) * radius);
    dl->AddLine(center, tip, ImGui::ColorConvertFloat4ToU32(ImVec4(c.x, c.y, c.z, active ? 0.8f : 0.45f)), 1.6f);
}

void DrawRegixLogoMark(ImDrawList* dl, ImVec2 pos, float size, const Palette& p) {
    const float r = size * 0.26f;
    dl->AddRectFilled(pos, ImVec2(pos.x + size, pos.y + size), IM_COL32(16, 21, 30, 255), r);
    const ImVec2 ctr(pos.x + size * 0.5f, pos.y + size * 0.5f);
    const float hr = size * 0.30f;
    ImVec2 hex[6];
    for (int i = 0; i < 6; ++i) {
        const float ang = static_cast<float>(i) * (kPi / 3.0f) - kPi * 0.5f;
        hex[i] = ImVec2(ctr.x + std::cos(ang) * hr, ctr.y + std::sin(ang) * hr);
    }
    dl->AddPolyline(hex, 6, ToU32(p.lime), ImDrawFlags_Closed, std::max(1.8f, size * 0.075f));
    dl->AddCircleFilled(ctr, size * 0.10f, ToU32(p.emerald), 16);
}

bool AnimatedThemeToggle(const char* id, ThemeController& theme, float width, float height) {
    ImGui::PushID(id);
    const ImVec2 pos = ImGui::GetCursorScreenPos();
    const bool clicked = ImGui::InvisibleButton("toggle", ImVec2(width, height));
    const bool hovered = ImGui::IsItemHovered();
    if (clicked) theme.toggle();

    const float hov = AnimateHover(id, hovered, 12.0f);
    const Palette& p = theme.palette();
    SmartTooltip(id, hovered, theme.isDark() ? "Switch to Light Mode" : "Switch to Dark Mode", p, 1.0f);

    ImDrawList* dl = ImGui::GetWindowDrawList();
    const float t = std::clamp(theme.progress(), 0.0f, 1.0f);
    const float rawT = theme.progress();
    const float r = height * 0.5f;

    const ImU32 trackCol = ImGui::ColorConvertFloat4ToU32(ImVec4(
        p.toggleTrackOff.x + (p.toggleTrackOn.x - p.toggleTrackOff.x) * t,
        p.toggleTrackOff.y + (p.toggleTrackOn.y - p.toggleTrackOff.y) * t,
        p.toggleTrackOff.z + (p.toggleTrackOn.z - p.toggleTrackOff.z) * t, 1.0f));
    dl->AddRectFilled(pos, ImVec2(pos.x + width, pos.y + height), trackCol, r);

    const ImU32 borderCol = ImGui::ColorConvertFloat4ToU32(ImVec4(
        p.border.x + (p.lime.x - p.border.x) * hov * 0.7f,
        p.border.y + (p.lime.y - p.border.y) * hov * 0.7f,
        p.border.z + (p.lime.z - p.border.z) * hov * 0.7f, 1.0f));
    dl->AddRect(pos, ImVec2(pos.x + width, pos.y + height), borderCol, r, 0, 1.0f + 0.6f * hov);

    if (t > 0.15f) {
        const float starA = std::clamp((t - 0.15f) / 0.85f, 0.0f, 1.0f);
        const ImU32 starCol = IM_COL32(220, 232, 255, static_cast<int>(starA * 220));
        dl->AddCircleFilled(ImVec2(pos.x + width * 0.24f, pos.y + height * 0.34f), 1.4f * starA, starCol, 12);
        dl->AddCircleFilled(ImVec2(pos.x + width * 0.37f, pos.y + height * 0.62f), 1.1f * starA, starCol, 12);
        dl->AddCircleFilled(ImVec2(pos.x + width * 0.17f, pos.y + height * 0.64f), 0.9f * starA, starCol, 12);
    }
    if (t < 0.85f) {
        const float sunDotA = std::clamp((0.85f - t) / 0.85f, 0.0f, 1.0f);
        dl->AddCircleFilled(ImVec2(pos.x + width * 0.77f, pos.y + height * 0.50f), 2.5f * sunDotA,
                            IM_COL32(150, 165, 185, static_cast<int>(sunDotA * 90)), 16);
    }

    const float pad = 3.0f;
    const float thumbD = height - pad * 2.0f;
    const float travel = width - thumbD - pad * 2.0f;
    const float stretch = std::min(7.0f, std::fabs(theme.thumbVelocity()) * 1.4f);
    const float thumbCX = pos.x + pad + thumbD * 0.5f + travel * rawT;
    const float thumbCY = pos.y + r;

    const ImVec2 thP0(thumbCX - thumbD * 0.5f - stretch * 0.5f, thumbCY - thumbD * 0.5f);
    const ImVec2 thP1(thumbCX + thumbD * 0.5f + stretch * 0.5f, thumbCY + thumbD * 0.5f);
    dl->AddRectFilled(ImVec2(thP0.x, thP0.y + 1.5f), ImVec2(thP1.x, thP1.y + 1.5f), IM_COL32(0, 0, 0, 42), thumbD * 0.5f);
    dl->AddRectFilled(thP0, thP1, ToU32(p.toggleThumb), thumbD * 0.5f);

    const ImVec2 ic(thumbCX, thumbCY);
    const float rot = t * (kPi * 0.5f);
    const float coreR = thumbD * (0.21f + 0.08f * t);
    dl->AddCircleFilled(ic, coreR, ToU32(p.toggleIcon), 24);

    if (t < 0.92f) {
        const float rayScale = std::clamp(1.0f - t * 1.15f, 0.0f, 1.0f);
        const float rIn = thumbD * 0.29f;
        const float rOut = rIn + thumbD * 0.11f * rayScale;
        const ImU32 rayCol = IM_COL32(232, 155, 30, static_cast<int>(rayScale * 255));
        for (int i = 0; i < 8; ++i) {
            const float ang = rot + static_cast<float>(i) * (kPi * 0.25f);
            dl->AddLine(ImVec2(ic.x + std::cos(ang) * rIn, ic.y + std::sin(ang) * rIn),
                        ImVec2(ic.x + std::cos(ang) * rOut, ic.y + std::sin(ang) * rOut), rayCol, 1.7f);
        }
    }
    if (t > 0.12f) {
        const float cutFrac = std::clamp((t - 0.12f) / 0.88f, 0.0f, 1.0f);
        const ImVec2 cutCenter(ic.x + thumbD * (0.34f - 0.22f * cutFrac),
                               ic.y - thumbD * (0.28f - 0.18f * cutFrac));
        dl->AddCircleFilled(cutCenter, coreR * 0.86f * cutFrac, ToU32(p.toggleThumb), 24);
    }

    ImGui::PopID();
    return clicked;
}

float MeasureDotMatrixText(const char* text, float height) {
    if (!text || !*text) return 0.0f;
    const float cell = height / 7.0f;
    float w = 0.0f;
    for (const char* ch = text; *ch; ++ch) {
        const bool narrow = (*ch == '.' || *ch == ':' || *ch == '1');
        w += (narrow ? 3.5f : 5.0f) * cell + cell * 1.15f;
    }
    return w;
}

void DrawDotMatrixText(ImDrawList* dl, ImVec2 pos, const char* text, float height, ImU32 color) {
    if (!text || !*text) return;
    const float cell = height / 7.0f;
    const float dotR = (std::max)(1.05f, cell * 0.36f);
    float x = std::floor(pos.x);
    const float y0 = std::floor(pos.y);

    for (const char* ch = text; *ch; ++ch) {
        const std::uint8_t* rows = GetGlyph5x7(*ch);
        const bool narrow = (*ch == '.' || *ch == ':' || *ch == '1');
        for (int r = 0; r < 7; ++r) {
            for (int c = 0; c < 5; ++c) {
                if (rows[r] & (1 << (4 - c))) {
                    dl->AddCircleFilled(ImVec2(x + (c + 0.5f) * cell, y0 + (r + 0.5f) * cell), dotR, color, 8);
                }
            }
        }
        x += (narrow ? 3.5f : 5.0f) * cell + cell * 1.15f;
    }
}

ImVec2 DrawPillBadge(ImDrawList* dl, ImVec2 pos, const char* text, ImU32 bgCol, ImU32 fgCol, float padX, float padY) {
    const ImVec2 ts = ImGui::CalcTextSize(text);
    const ImVec2 p0(std::floor(pos.x), std::floor(pos.y));
    const ImVec2 p1(p0.x + ts.x + padX * 2.0f, p0.y + ts.y + padY * 2.0f);
    dl->AddRectFilled(p0, p1, bgCol, (p1.y - p0.y) * 0.5f);
    dl->AddText(ImVec2(std::floor(p0.x + padX), std::floor(p0.y + padY)), fgCol, text);
    return ImVec2(p1.x - p0.x, p1.y - p0.y);
}

void DrawDottedEqualizer(ImDrawList* dl, ImVec2 p0, ImVec2 p1, int score01to100, float animTime, ImU32 col) {
    const int cols = 28;
    const float w = p1.x - p0.x;
    const float h = p1.y - p0.y;
    const float stepX = w / static_cast<float>(cols);
    const float stepY = 5.5f;
    const float maxDots = std::max(3.0f, h / stepY);
    const float norm = std::clamp(static_cast<float>(score01to100) / 100.0f, 0.15f, 1.0f);
    const ImVec4 cv = ImGui::ColorConvertU32ToFloat4(col);

    for (int i = 0; i < cols; ++i) {
        const float u = static_cast<float>(i) / static_cast<float>(cols - 1);
        const float env = 0.25f + 0.75f * std::sin(u * kPi);
        const float wave = 0.65f + 0.35f * std::sin(animTime * 2.2f + i * 0.65f);
        const int count = std::max(1, static_cast<int>(maxDots * env * wave * norm));
        const float cx = p0.x + (i + 0.5f) * stepX;
        for (int d = 0; d < count; ++d) {
            const float cy = p1.y - d * stepY - 2.0f;
            const float a = 0.35f + 0.60f * (static_cast<float>(d + 1) / maxDots);
            dl->AddCircleFilled(ImVec2(cx, cy), 1.6f, ImGui::ColorConvertFloat4ToU32(ImVec4(cv.x, cv.y, cv.z, a)), 6);
        }
    }
}

void DrawWaveform(ImDrawList* dl, ImVec2 p0, ImVec2 p1, int riskScore, float animTime, ImU32 lineCol, ImU32 dotCol) {
    const float w = p1.x - p0.x;
    const float h = p1.y - p0.y;
    const float midY = p0.y + h * 0.52f;
    const float ampScale = 0.28f + 0.65f * std::clamp(static_cast<float>(riskScore) / 100.0f, 0.0f, 1.0f);
    const int pts = 42;
    std::vector<ImVec2> poly;
    poly.reserve(pts);

    for (int i = 0; i < pts; ++i) {
        const float u = static_cast<float>(i) / static_cast<float>(pts - 1);
        float yOff = std::sin(u * 18.0f - animTime * 2.4f) * 0.22f;
        const float spike = std::fmod(u * 4.0f + animTime * 0.15f, 1.0f);
        if (spike > 0.42f && spike < 0.48f) yOff -= 0.72f;
        else if (spike >= 0.48f && spike < 0.53f) yOff += 0.50f;
        else if (spike >= 0.53f && spike < 0.58f) yOff -= 0.30f;
        poly.emplace_back(p0.x + u * w, midY + yOff * h * ampScale * 0.58f);
    }
    dl->AddPolyline(poly.data(), static_cast<int>(poly.size()), lineCol, 0, 1.8f);
    const ImVec2 hi = poly[pts / 2];
    dl->AddCircleFilled(hi, 4.5f, dotCol, 16);
    dl->AddCircle(hi, 7.5f, IM_COL32(255, 255, 255, 130), 16, 1.2f);
}

void DrawRadialDotRing(ImDrawList* dl, ImVec2 center, float radius, const Palette& p, float ratio, float animTime) {
    const int spokes = 22;
    const int rings = 4;
    const std::array<ImU32, 4> cols = { ToU32(p.info), ToU32(p.emerald), ToU32(p.gold), ToU32(p.coral) };
    for (int s = 0; s < spokes; ++s) {
        const float ang = static_cast<float>(s) * (2.0f * kPi / spokes) + animTime * 0.12f;
        for (int rg = 0; rg < rings; ++rg) {
            const float rr = radius * (0.48f + rg * 0.17f);
            const float lit = (static_cast<float>(s) / spokes <= std::clamp(ratio, 0.15f, 1.0f)) ? 0.92f : 0.22f;
            const ImVec4 cv = ImGui::ColorConvertU32ToFloat4(cols[(s + rg) % cols.size()]);
            dl->AddCircleFilled(ImVec2(center.x + std::cos(ang) * rr, center.y + std::sin(ang) * rr),
                                rg == rings - 1 ? 2.1f : 1.7f,
                                ImGui::ColorConvertFloat4ToU32(ImVec4(cv.x, cv.y, cv.z, lit)), 8);
        }
    }
}

void DrawPulseConcentric(ImDrawList* dl, ImVec2 center, float maxRadius, float animTime, bool active) {
    const float speed = active ? 3.2f : 1.2f;
    for (int i = 0; i < 6; ++i) {
        const float phase = std::fmod(animTime * speed * 0.25f + static_cast<float>(i) / 6.0f, 1.0f);
        const float r = 6.0f + phase * (maxRadius - 6.0f);
        const float a = (1.0f - phase) * (active ? 0.78f : 0.45f);
        dl->AddCircle(center, r, IM_COL32(255, 255, 255, static_cast<int>(a * 255)), 40, 1.5f);
    }
    dl->AddCircleFilled(center, 11.0f, IM_COL32(255, 255, 255, 110), 24);
    dl->AddCircleFilled(center, 5.5f, IM_COL32(255, 255, 255, 240), 20);
}

void DrawSteppedChart(ImDrawList* dl, ImVec2 p0, ImVec2 p1, ImU32 lineCol, ImU32 fillCol, ImU32 dotCol) {
    const float w = p1.x - p0.x;
    const float h = p1.y - p0.y;
    const float levels[4] = { 0.35f, 0.72f, 0.48f, 0.18f };
    const float stepW = w / 4.0f;
    for (int i = 0; i < 4; ++i) {
        const float x0 = p0.x + i * stepW;
        const float x1 = x0 + stepW;
        const float y = p0.y + levels[i] * h;
        dl->AddRectFilled(ImVec2(x0, y), ImVec2(x1, p1.y), fillCol);
        dl->AddLine(ImVec2(x0, y), ImVec2(x1, y), lineCol, 2.0f);
        if (i < 3) dl->AddLine(ImVec2(x1, y), ImVec2(x1, p0.y + levels[i + 1] * h), lineCol, 1.6f);
    }
    const ImVec2 dot(p0.x + stepW * 3.55f, p0.y + levels[3] * h);
    dl->AddCircleFilled(dot, 4.5f, dotCol, 16);
    dl->AddCircle(dot, 7.5f, IM_COL32(255, 255, 255, 180), 16, 1.5f);
}

void DrawArcGauge(ImDrawList* dl, ImVec2 center, float radius, float value01, ImU32 trackCol, ImU32 activeCol, ImU32 dotCol) {
    value01 = std::clamp(value01, 0.0f, 1.0f);
    dl->PathArcTo(center, radius, kPi, 2.0f * kPi, 40);
    dl->PathStroke(trackCol, 0, 2.5f);
    dl->PathArcTo(center, radius, kPi, kPi + kPi * value01, 40);
    dl->PathStroke(activeCol, 0, 3.0f);
    const float ang = kPi + kPi * value01;
    const ImVec2 dot(center.x + std::cos(ang) * radius, center.y + std::sin(ang) * radius);
    dl->AddCircleFilled(dot, 4.5f, dotCol, 16);
    dl->AddCircle(dot, 7.0f, IM_COL32(255, 255, 255, 190), 16, 1.2f);
}

void DrawGoldWaves(ImDrawList* dl, ImVec2 p0, ImVec2 p1, float animTime, ImU32 lineCol, ImU32 dotCol) {
    const float w = p1.x - p0.x;
    const float h = p1.y - p0.y;
    const float midY = p0.y + h * 0.5f;
    for (int wave = 0; wave < 2; ++wave) {
        std::vector<ImVec2> pts;
        const int n = 36;
        pts.reserve(n);
        for (int i = 0; i < n; ++i) {
            const float u = static_cast<float>(i) / static_cast<float>(n - 1);
            const float env = std::sin(u * kPi);
            pts.emplace_back(p0.x + u * w, midY + std::sin(u * 2.5f * kPi + animTime * (wave ? -1.4f : 1.7f) + wave * kPi) * h * 0.42f * env);
        }
        dl->AddPolyline(pts.data(), n, lineCol, 0, wave == 0 ? 1.8f : 1.2f);
    }
    dl->AddCircleFilled(ImVec2(p0.x + 8.0f, midY), 4.0f, dotCol, 16);
}

bool PillNavButton(const char* label, const char* badge, bool active, const Palette& p,
                   ImU32 badgeBg, ImU32 badgeFg, const char* tooltipText, float height) {
    const ImVec2 pos = ImGui::GetCursorScreenPos();
    const float width = ImGui::GetContentRegionAvail().x;
    const bool clicked = ImGui::InvisibleButton(label, ImVec2(width, height));
    const bool hovered = ImGui::IsItemHovered();
    const float hov = AnimateHover((std::string("nav_") + label).c_str(), hovered, 12.0f);
    SmartTooltip(label, hovered, tooltipText, p, 1.0f);

    ImDrawList* dl = ImGui::GetWindowDrawList();
    const float rounding = height * 0.5f;
    const float slideX = hov * 2.5f; // gentle hover slide!

    if (active) {
        dl->AddRectFilled(ImVec2(pos.x, pos.y + 2.0f), ImVec2(pos.x + width, pos.y + height + 2.0f), ToU32(p.shadow), rounding);
        dl->AddRectFilled(pos, ImVec2(pos.x + width, pos.y + height), ToU32(p.pillActive), rounding);
        dl->AddRect(pos, ImVec2(pos.x + width, pos.y + height), ToU32(p.border), rounding, 0, 1.0f);
        // Acid-lime active indicator dot
        dl->AddCircleFilled(ImVec2(pos.x + 14.0f, pos.y + height * 0.5f), 3.2f, ToU32(p.emerald), 12);
    } else if (hov > 0.01f) {
        dl->AddRectFilled(pos, ImVec2(pos.x + width, pos.y + height), ToU32(p.pillHover, hov * 0.85f), rounding);
    }

    const char* hash = std::strstr(label, "##");
    const char* textEnd = hash ? hash : (label + std::strlen(label));
    const ImVec2 ts = ImGui::CalcTextSize(label, textEnd);
    const float textX = pos.x + (active ? 26.0f : (16.0f + slideX));
    dl->AddText(ImVec2(std::floor(textX), std::floor(pos.y + (height - ts.y) * 0.5f)),
                ToU32(active ? p.text : p.textSecondary), label, textEnd);

    if (badge && *badge) {
        const ImVec2 bs = ImGui::CalcTextSize(badge);
        const float padX = 8.0f, padY = 2.0f;
        const float bw = bs.x + padX * 2.0f;
        const float bh = bs.y + padY * 2.0f;
        const ImVec2 bp(std::floor(pos.x + width - bw - 8.0f), std::floor(pos.y + (height - bh) * 0.5f));
        dl->AddRectFilled(bp, ImVec2(bp.x + bw, bp.y + bh), badgeBg, bh * 0.5f);
        dl->AddText(ImVec2(bp.x + padX, bp.y + padY), badgeFg, badge);
    }
    return clicked;
}

bool ActionPillButton(const char* label, const Palette& p, bool primary, const char* tooltipText, float height) {
    const char* hash = std::strstr(label, "##");
    const char* textEnd = hash ? hash : (label + std::strlen(label));
    const ImVec2 ts = ImGui::CalcTextSize(label, textEnd);
    const float w = ts.x + 28.0f;
    const ImVec2 pos = ImGui::GetCursorScreenPos();
    const bool clicked = ImGui::InvisibleButton(label, ImVec2(w, height));
    const bool hovered = ImGui::IsItemHovered();
    const float hov = AnimateHover((std::string("act_") + label).c_str(), hovered, 13.0f);
    SmartTooltip(label, hovered, tooltipText, p, 1.0f);

    const float liftY = -1.2f * hov; // crisp subtle hover lift
    const ImVec2 p0(std::floor(pos.x), std::floor(pos.y + liftY));
    const ImVec2 p1(p0.x + w, p0.y + height);

    ImDrawList* dl = ImGui::GetWindowDrawList();
    if (hov > 0.05f) {
        dl->AddRectFilled(ImVec2(p0.x, p0.y + 3.0f), ImVec2(p1.x, p1.y + 3.0f),
                          ToU32(p.shadow, 0.7f * hov), height * 0.5f);
    }
    const ImU32 bg = primary
                         ? ToU32(hovered ? p.darkBtnHover : p.darkBtn)
                         : ToU32(hovered ? p.pillHover : p.card);
    const ImU32 fg = primary ? ToU32(p.darkBtnText) : ToU32(p.text);
    dl->AddRectFilled(p0, p1, bg, height * 0.5f);
    if (!primary) {
        const ImU32 bc = hov > 0.1f ? ToU32(p.border, 1.0f) : ToU32(p.borderSoft, 1.0f);
        dl->AddRect(p0, p1, bc, height * 0.5f, 0, 1.0f + 0.35f * hov);
    }
    dl->AddText(ImVec2(std::floor(p0.x + 14.0f), std::floor(p0.y + (height - ts.y) * 0.5f)), fg, label, textEnd);
    return clicked;
}

} // namespace regix::ui::widgets
