#include "app/ui/theme.hpp"

#include <algorithm>
#include <cmath>

namespace regix::ui {

namespace {

ImVec4 Hex(unsigned int rgb, float a = 1.0f) {
    return ImVec4(
        static_cast<float>((rgb >> 16) & 0xFF) / 255.0f,
        static_cast<float>((rgb >> 8) & 0xFF) / 255.0f,
        static_cast<float>(rgb & 0xFF) / 255.0f,
        a);
}

ImVec4 LerpVec4(const ImVec4& a, const ImVec4& b, float t) {
    return ImVec4(
        a.x + (b.x - a.x) * t,
        a.y + (b.y - a.y) * t,
        a.z + (b.z - a.z) * t,
        a.w + (b.w - a.w) * t);
}

} // namespace

Palette MakeLightPalette() {
    Palette p{};
    p.bgCanvas      = Hex(0xEEF0F4);
    p.card          = Hex(0xFFFFFF);
    p.cardAlt       = Hex(0xF6F7FA);
    p.cardMuted     = Hex(0xECEFF4);
    p.pillBg        = Hex(0xF4F6F9);
    p.pillHover     = Hex(0xE8ECF2);
    p.pillActive    = Hex(0xFFFFFF);
    p.border        = Hex(0xDCE1E9);
    p.borderSoft    = Hex(0xE8ECF2);
    p.shadow        = ImVec4(0.08f, 0.12f, 0.20f, 0.06f);

    p.text          = Hex(0x161B22);
    p.textSecondary = Hex(0x525D6E);
    p.textMuted     = Hex(0x8B95A5);
    p.textOnAccent  = Hex(0xFFFFFF);

    p.lime          = Hex(0xDCFA36);
    p.limeText      = Hex(0x1B2204);
    p.darkBtn       = Hex(0x15181E);
    p.darkBtnHover  = Hex(0x272C36);
    p.darkBtnText   = Hex(0xFFFFFF);

    p.emerald       = Hex(0x36B23A);
    p.emeraldDeep   = Hex(0x1B8730);
    p.emeraldSoft   = Hex(0xEAF7EB);
    p.coral         = Hex(0xE54D4D);
    p.coralGlow     = Hex(0xF05B30);
    p.steel         = Hex(0x8FA3B8);
    p.rose          = Hex(0xEE5992);
    p.roseDeep      = Hex(0xD93877);
    p.gold          = Hex(0xE0B136);
    p.goldDeep      = Hex(0xC28B20);
    p.teal          = Hex(0x4E8E9E);
    p.tealDeep      = Hex(0x2E6575);
    p.info          = Hex(0x3A86C8);

    p.greenCardTopL = Hex(0xB8A464);
    p.greenCardTopR = Hex(0x63BD5A);
    p.greenCardBotL = Hex(0x4FA94C);
    p.greenCardBotR = Hex(0x1D9834);

    p.pulseCardTopL = Hex(0x90A0B2);
    p.pulseCardTopR = Hex(0xB29384);
    p.pulseCardBotL = Hex(0x91A3B4);
    p.pulseCardBotR = Hex(0xB6C1CC);

    p.pinkCardTop   = Hex(0xF387B1);
    p.pinkCardBot   = Hex(0xE99EC0);

    p.goldCardTop   = Hex(0xC19A6B);
    p.goldCardBot   = Hex(0xE2C12D);

    p.tealCardTop   = Hex(0x5290A2);
    p.tealCardBot   = Hex(0x316676);

    p.toggleTrackOff = Hex(0xDDE3EC);
    p.toggleTrackOn  = Hex(0x1E2532);
    p.toggleThumb    = Hex(0xFFFFFF);
    p.toggleIcon     = Hex(0xE89B1E);
    return p;
}

Palette MakeDarkPalette() {
    Palette p{};
    p.bgCanvas      = Hex(0x0C0F15);
    p.card          = Hex(0x141922);
    p.cardAlt       = Hex(0x1A212D);
    p.cardMuted     = Hex(0x1F2735);
    p.pillBg        = Hex(0x171D28);
    p.pillHover     = Hex(0x222B3B);
    p.pillActive    = Hex(0x232C3C);
    p.border        = Hex(0x2A3446);
    p.borderSoft    = Hex(0x202838);
    p.shadow        = ImVec4(0.0f, 0.0f, 0.0f, 0.35f);

    p.text          = Hex(0xEEF2F8);
    p.textSecondary = Hex(0xA4B1C4);
    p.textMuted     = Hex(0x6E7B91);
    p.textOnAccent  = Hex(0xFFFFFF);

    p.lime          = Hex(0xD8FA3A);
    p.limeText      = Hex(0x111702);
    p.darkBtn       = Hex(0xEEF2F8);
    p.darkBtnHover  = Hex(0xD5DCE7);
    p.darkBtnText   = Hex(0x10141C);

    p.emerald       = Hex(0x3CCB57);
    p.emeraldDeep   = Hex(0x1E8F36);
    p.emeraldSoft   = Hex(0x162C1E);
    p.coral         = Hex(0xFF5E6C);
    p.coralGlow     = Hex(0xFF6B3D);
    p.steel         = Hex(0x3F4E63);
    p.rose          = Hex(0xF05898);
    p.roseDeep      = Hex(0xB82E6A);
    p.gold          = Hex(0xE8B838);
    p.goldDeep      = Hex(0xA37416);
    p.teal          = Hex(0x4CA2B8);
    p.tealDeep      = Hex(0x22515E);
    p.info          = Hex(0x52A8F0);

    p.greenCardTopL = Hex(0x575229);
    p.greenCardTopR = Hex(0x287A35);
    p.greenCardBotL = Hex(0x1D5E29);
    p.greenCardBotR = Hex(0x0E4A20);

    p.pulseCardTopL = Hex(0x2D3847);
    p.pulseCardTopR = Hex(0x5C3A34);
    p.pulseCardBotL = Hex(0x222B37);
    p.pulseCardBotR = Hex(0x313D4E);

    p.pinkCardTop   = Hex(0x9A2E5E);
    p.pinkCardBot   = Hex(0x5E2041);

    p.goldCardTop   = Hex(0x6C5123);
    p.goldCardBot   = Hex(0x8D7412);

    p.tealCardTop   = Hex(0x265463);
    p.tealCardBot   = Hex(0x163640);

    p.toggleTrackOff = Hex(0xDDE3EC);
    p.toggleTrackOn  = Hex(0x263042);
    p.toggleThumb    = Hex(0x11161F);
    p.toggleIcon     = Hex(0xDCE8FF);
    return p;
}

Palette LerpPalette(const Palette& a, const Palette& b, float t) {
    Palette o{};
    t = std::clamp(t, 0.0f, 1.0f);
    o.bgCanvas      = LerpVec4(a.bgCanvas, b.bgCanvas, t);
    o.card          = LerpVec4(a.card, b.card, t);
    o.cardAlt       = LerpVec4(a.cardAlt, b.cardAlt, t);
    o.cardMuted     = LerpVec4(a.cardMuted, b.cardMuted, t);
    o.pillBg        = LerpVec4(a.pillBg, b.pillBg, t);
    o.pillHover     = LerpVec4(a.pillHover, b.pillHover, t);
    o.pillActive    = LerpVec4(a.pillActive, b.pillActive, t);
    o.border        = LerpVec4(a.border, b.border, t);
    o.borderSoft    = LerpVec4(a.borderSoft, b.borderSoft, t);
    o.shadow        = LerpVec4(a.shadow, b.shadow, t);
    o.text          = LerpVec4(a.text, b.text, t);
    o.textSecondary = LerpVec4(a.textSecondary, b.textSecondary, t);
    o.textMuted     = LerpVec4(a.textMuted, b.textMuted, t);
    o.textOnAccent  = LerpVec4(a.textOnAccent, b.textOnAccent, t);
    o.lime          = LerpVec4(a.lime, b.lime, t);
    o.limeText      = LerpVec4(a.limeText, b.limeText, t);
    o.darkBtn       = LerpVec4(a.darkBtn, b.darkBtn, t);
    o.darkBtnHover  = LerpVec4(a.darkBtnHover, b.darkBtnHover, t);
    o.darkBtnText   = LerpVec4(a.darkBtnText, b.darkBtnText, t);
    o.emerald       = LerpVec4(a.emerald, b.emerald, t);
    o.emeraldDeep   = LerpVec4(a.emeraldDeep, b.emeraldDeep, t);
    o.emeraldSoft   = LerpVec4(a.emeraldSoft, b.emeraldSoft, t);
    o.coral         = LerpVec4(a.coral, b.coral, t);
    o.coralGlow     = LerpVec4(a.coralGlow, b.coralGlow, t);
    o.steel         = LerpVec4(a.steel, b.steel, t);
    o.rose          = LerpVec4(a.rose, b.rose, t);
    o.roseDeep      = LerpVec4(a.roseDeep, b.roseDeep, t);
    o.gold          = LerpVec4(a.gold, b.gold, t);
    o.goldDeep      = LerpVec4(a.goldDeep, b.goldDeep, t);
    o.teal          = LerpVec4(a.teal, b.teal, t);
    o.tealDeep      = LerpVec4(a.tealDeep, b.tealDeep, t);
    o.info          = LerpVec4(a.info, b.info, t);
    o.greenCardTopL = LerpVec4(a.greenCardTopL, b.greenCardTopL, t);
    o.greenCardTopR = LerpVec4(a.greenCardTopR, b.greenCardTopR, t);
    o.greenCardBotL = LerpVec4(a.greenCardBotL, b.greenCardBotL, t);
    o.greenCardBotR = LerpVec4(a.greenCardBotR, b.greenCardBotR, t);
    o.pulseCardTopL = LerpVec4(a.pulseCardTopL, b.pulseCardTopL, t);
    o.pulseCardTopR = LerpVec4(a.pulseCardTopR, b.pulseCardTopR, t);
    o.pulseCardBotL = LerpVec4(a.pulseCardBotL, b.pulseCardBotL, t);
    o.pulseCardBotR = LerpVec4(a.pulseCardBotR, b.pulseCardBotR, t);
    o.pinkCardTop   = LerpVec4(a.pinkCardTop, b.pinkCardTop, t);
    o.pinkCardBot   = LerpVec4(a.pinkCardBot, b.pinkCardBot, t);
    o.goldCardTop   = LerpVec4(a.goldCardTop, b.goldCardTop, t);
    o.goldCardBot   = LerpVec4(a.goldCardBot, b.goldCardBot, t);
    o.tealCardTop   = LerpVec4(a.tealCardTop, b.tealCardTop, t);
    o.tealCardBot   = LerpVec4(a.tealCardBot, b.tealCardBot, t);
    o.toggleTrackOff = LerpVec4(a.toggleTrackOff, b.toggleTrackOff, t);
    o.toggleTrackOn  = LerpVec4(a.toggleTrackOn, b.toggleTrackOn, t);
    o.toggleThumb    = LerpVec4(a.toggleThumb, b.toggleThumb, t);
    o.toggleIcon     = LerpVec4(a.toggleIcon, b.toggleIcon, t);
    return o;
}

void ThemeController::forceSet(bool dark) {
    targetDark_ = dark;
    t_ = dark ? 1.0f : 0.0f;
    vel_ = 0.0f;
    current_ = dark ? dark_ : light_;
}

void ThemeController::update(float dt) {
    dt = std::clamp(dt, 0.0f, 0.05f);
    const float target = targetDark_ ? 1.0f : 0.0f;
    // Motion-Primitives-style underdamped/snappy spring (stiffness 320, damping 28)
    constexpr float kStiffness = 320.0f;
    constexpr float kDamping = 28.0f;
    const float accel = kStiffness * (target - t_) - kDamping * vel_;
    vel_ += accel * dt;
    t_ += vel_ * dt;
    if (std::fabs(target - t_) < 0.001f && std::fabs(vel_) < 0.001f) {
        t_ = target;
        vel_ = 0.0f;
    }
    const float visualT = std::clamp(t_, 0.0f, 1.0f);
    current_ = LerpPalette(light_, dark_, visualT);
}

void ThemeController::applyImGuiStyle() const {
    const Palette& p = current_;
    ImGuiStyle& s = ImGui::GetStyle();
    s.WindowRounding = 0.0f;
    s.ChildRounding = 18.0f;
    s.FrameRounding = 12.0f;
    s.PopupRounding = 14.0f;
    s.ScrollbarRounding = 8.0f;
    s.GrabRounding = 10.0f;
    s.TabRounding = 12.0f;
    s.WindowBorderSize = 0.0f;
    s.ChildBorderSize = 1.0f;
    s.FrameBorderSize = 1.0f;
    s.ScrollbarSize = 9.0f;
    s.WindowPadding = ImVec2(16, 14);
    s.FramePadding = ImVec2(12, 7);
    s.ItemSpacing = ImVec2(10, 8);
    s.CellPadding = ImVec2(10, 7);

    ImVec4* c = s.Colors;
    c[ImGuiCol_WindowBg]         = p.bgCanvas;
    c[ImGuiCol_ChildBg]          = p.card;
    c[ImGuiCol_PopupBg]          = p.card;
    c[ImGuiCol_Border]           = p.borderSoft;
    c[ImGuiCol_BorderShadow]     = ImVec4(0, 0, 0, 0);
    c[ImGuiCol_FrameBg]          = p.cardAlt;
    c[ImGuiCol_FrameBgHovered]   = p.pillHover;
    c[ImGuiCol_FrameBgActive]    = p.cardMuted;
    c[ImGuiCol_Button]           = p.pillBg;
    c[ImGuiCol_ButtonHovered]    = p.pillHover;
    c[ImGuiCol_ButtonActive]     = p.cardMuted;
    c[ImGuiCol_Header]           = p.pillHover;
    c[ImGuiCol_HeaderHovered]    = p.cardMuted;
    c[ImGuiCol_HeaderActive]     = p.border;
    c[ImGuiCol_TableHeaderBg]    = p.cardAlt;
    c[ImGuiCol_TableBorderLight] = p.borderSoft;
    c[ImGuiCol_TableBorderStrong]= p.border;
    c[ImGuiCol_TableRowBg]       = ImVec4(0, 0, 0, 0);
    c[ImGuiCol_TableRowBgAlt]    = ImVec4(p.cardAlt.x, p.cardAlt.y, p.cardAlt.z, 0.55f);
    c[ImGuiCol_Text]             = p.text;
    c[ImGuiCol_TextDisabled]     = p.textMuted;
    c[ImGuiCol_CheckMark]        = p.emerald;
    c[ImGuiCol_SliderGrab]       = p.emerald;
    c[ImGuiCol_SliderGrabActive] = p.emeraldDeep;
    c[ImGuiCol_PlotHistogram]    = p.emerald;
    c[ImGuiCol_ScrollbarBg]      = ImVec4(0, 0, 0, 0);
    c[ImGuiCol_ScrollbarGrab]    = p.border;
    c[ImGuiCol_ScrollbarGrabHovered] = p.textMuted;
    c[ImGuiCol_ScrollbarGrabActive]  = p.textSecondary;
    c[ImGuiCol_Separator]        = p.borderSoft;
}

} // namespace regix::ui
