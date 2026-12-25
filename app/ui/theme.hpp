#pragma once

#include <imgui.h>

namespace regix::ui {

struct Palette {
    // Surfaces
    ImVec4 bgCanvas;
    ImVec4 card;
    ImVec4 cardAlt;
    ImVec4 cardMuted;
    ImVec4 pillBg;
    ImVec4 pillHover;
    ImVec4 pillActive;
    ImVec4 border;
    ImVec4 borderSoft;
    ImVec4 shadow;

    // Text
    ImVec4 text;
    ImVec4 textSecondary;
    ImVec4 textMuted;
    ImVec4 textOnAccent;

    // Accents & semantic badges
    ImVec4 lime;
    ImVec4 limeText;
    ImVec4 darkBtn;
    ImVec4 darkBtnHover;
    ImVec4 darkBtnText;

    ImVec4 emerald;
    ImVec4 emeraldDeep;
    ImVec4 emeraldSoft;
    ImVec4 coral;
    ImVec4 coralGlow;
    ImVec4 steel;
    ImVec4 rose;
    ImVec4 roseDeep;
    ImVec4 gold;
    ImVec4 goldDeep;
    ImVec4 teal;
    ImVec4 tealDeep;
    ImVec4 info;

    // Gradient endpoints for hero bento cards
    ImVec4 greenCardTopL;
    ImVec4 greenCardTopR;
    ImVec4 greenCardBotL;
    ImVec4 greenCardBotR;

    ImVec4 pulseCardTopL;
    ImVec4 pulseCardTopR;
    ImVec4 pulseCardBotL;
    ImVec4 pulseCardBotR;

    ImVec4 pinkCardTop;
    ImVec4 pinkCardBot;

    ImVec4 goldCardTop;
    ImVec4 goldCardBot;

    ImVec4 tealCardTop;
    ImVec4 tealCardBot;

    // Toggle widget
    ImVec4 toggleTrackOff;
    ImVec4 toggleTrackOn;
    ImVec4 toggleThumb;
    ImVec4 toggleIcon;
};

Palette MakeLightPalette();
Palette MakeDarkPalette();
Palette LerpPalette(const Palette& a, const Palette& b, float t);

inline ImU32 ToU32(const ImVec4& c, float alphaMul = 1.0f) {
    return ImGui::ColorConvertFloat4ToU32(ImVec4(c.x, c.y, c.z, c.w * alphaMul));
}

class ThemeController {
public:
    ThemeController() : current_(MakeLightPalette()) {}

    void setDarkMode(bool dark) { targetDark_ = dark; }
    void toggle() { targetDark_ = !targetDark_; }
    [[nodiscard]] bool isDark() const noexcept { return targetDark_; }
    [[nodiscard]] float progress() const noexcept { return t_; } // 0 = light, 1 = dark
    [[nodiscard]] float thumbVelocity() const noexcept { return vel_; }

    // Smooth critically-damped spring update called once per frame
    void update(float dt);
    void forceSet(bool dark);

    [[nodiscard]] const Palette& palette() const noexcept { return current_; }
    void applyImGuiStyle() const;

private:
    bool targetDark_ = false; // Default matches reference light frosted look; animated toggle switches to dark
    float t_ = 0.0f;
    float vel_ = 0.0f;
    Palette light_ = MakeLightPalette();
    Palette dark_ = MakeDarkPalette();
    Palette current_;
};

} // namespace regix::ui
