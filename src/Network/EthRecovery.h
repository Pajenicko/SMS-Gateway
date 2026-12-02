/**
 * Ethernet recovery policy (M7): when the PHY reports a link that carries
 * nothing, or loses a link and never gets it back, the PHY is reset with a
 * bounded backoff - without ever resetting a slow but working network.
 *
 * Observed on the bench (M7 scenario e, LAN8720A on a managed switch):
 * shortly after the switch port goes down the PHY reports a negotiated
 * link (BMSR link + auto-negotiation complete, ANLPAR = its own ANAR plus
 * ACK, no next page) while the switch has no link, and it stays there:
 * the switch never sees a link again, nothing is received, DHCP never
 * answers. An auto-negotiation restart over MDIO did not clear it, a PHY
 * reset did. After a reset the PHY sometimes never completed
 * auto-negotiation while the port was up; a second reset linked.
 *
 * The discriminator is reception from other stations: the phantom link
 * receives nothing from anyone (the switch sees no link) - only, now and
 * then, the gateway's own frames coming back (counted apart: an echo is
 * part of the phantom's signature), while a slow network still delivers
 * frames (broadcasts, ARP, a DHCP answer; and BPDUs, LLDP, EAPOL, which
 * the MAC takes through three filter entries). Reasons for a reset:
 *   Silent   link up and not a single frame from another station for
 *            SILENT_FAST_MS when the phantom's signature is there (the link
 *            came up within SIGNATURE_MS of a loss that was not our own
 *            reset - on the bench it does after 2 s - or an echo of our own
 *            frames arrived; any frame from another station clears it), else
 *            SILENT_MS (more than two periods of LLDP / 802.1X EAPOL, 30 s,
 *            plus jitter). Static address: only once the gateway has
 *            answered ARP at least once since boot (since boot, not since
 *            the link-up: the phantom link never answers), else only after
 *            STATIC_UNSEEN_MS of total silence and at the 10 min cadence
 *            (a quiet isolated LAN pays one link bounce per 10 min).
 *   NoIp     DHCP, link up, frames arriving, still no address after
 *            NO_IP_MS (a fallback; spanning tree, 802.1X / MAB and slow
 *            servers answer well within it; a LAN without any DHCP server
 *            is reset at the cadence below, harmlessly).
 *   Down     link down for DOWN_MS - only after a link was lost (or inside
 *            a reset streak): a board without a cable is never reset.
 * The first FAST_TRIES resets of a streak may come BACKOFF_FIRST_MS apart
 * (each reason also waits its own time from the last reset), then the
 * interval doubles up to BACKOFF_MAX_MS; a static-address Silent reset
 * that did not help goes straight to BACKOFF_MAX_MS. A link with an
 * address (and, static, with reception) for HEALTHY_MS ends the streak.
 * A router outage costs nothing while other stations talk (their frames
 * are reception); on an otherwise silent static LAN it costs a link
 * bounce at the 10 min cadence.
 *
 * Pure C++ (native tests: test/test_eth_recovery).
 */

#pragma once

#include <stdint.h>

namespace EthRecovery
{

constexpr uint32_t SILENT_FAST_MS = 30000;   // nothing received, with the phantom's signature
constexpr uint32_t SILENT_MS = 65000;        // nothing received otherwise (> 2 x 30 s LLDP / EAPOL)
constexpr uint32_t SIGNATURE_MS = 5000;      // a link-up this soon after the loss
constexpr uint32_t RESET_DOWN_MS = 10000;    // a link-down this soon after our reset is the reset's
constexpr uint32_t STATIC_UNSEEN_MS = 600000; // static, the gateway never answered: total silence
constexpr uint32_t NO_IP_MS = 180000;        // frames arrive but no DHCP address (fallback)
constexpr uint32_t DOWN_MS = 30000;          // down after a lost link / inside a streak
constexpr uint32_t BACKOFF_FIRST_MS = 30000;
constexpr uint32_t FAST_TRIES = 10;          // resets at BACKOFF_FIRST_MS before the interval grows
constexpr uint32_t BACKOFF_MAX_MS = 600000;
constexpr uint32_t HEALTHY_MS = 60000;

enum class Action : uint8_t
{
    None,
    ResetPhy,
};

enum class Reason : uint8_t
{
    None,
    Silent,
    NoIp,
    Down,
};

struct Input
{
    bool link = false;
    bool hasIp = false;
    bool staticIp = false;
    bool gatewayResolved = false; // static: the gateway's ARP entry is there now
    uint32_t rxFrames = 0;        // frames received from other stations (a wrapping counter)
    uint32_t rxOwn = 0;           // frames with our own source address (an echo; wrapping)
    bool resetRunning = false;    // a reset is still in progress: nothing new is asked
};

class Policy
{
public:
    // Called every loop pass; at most one action per call. `now` in ms
    // (wraps: only differences are used)
    Action step(const Input &in, uint32_t now)
    {
        if (!started_)
        {
            started_ = true;
            rxSeen_ = in.rxFrames;
            ownSeen_ = in.rxOwn;
            lastRx_ = linkSince_ = downSince_ = healthySince_ = now;
            link_ = in.link;
        }
        if (in.rxFrames != rxSeen_)
        {
            rxSeen_ = in.rxFrames;
            lastRx_ = now;
            signature_ = false; // another station talks: no phantom (it receives nobody)
        }
        if (in.rxOwn != ownSeen_)
        {
            ownSeen_ = in.rxOwn;
            signature_ = in.link; // our own frames back: the phantom's echo
        }
        if (in.link != link_)
        {
            link_ = in.link;
            (in.link ? linkSince_ : downSince_) = now;
            if (in.link)
            {
                lastRx_ = now; // the silence counts from the link-up
                // a quick link-up after a loss - not after our own reset (that
                // flap proves nothing; the phantom's echo still counts)
                signature_ = wasUp_ && now - downSince_ <= SIGNATURE_MS && !downByReset_;
            }
            else
            {
                signature_ = false;
                downByReset_ = streak_ && now - lastAction_ <= RESET_DOWN_MS;
                if (wasUp_)
                {
                    lostLink_ = true; // a link was lost: Down may be reset
                }
            }
        }
        if (in.link)
        {
            wasUp_ = true;
        }
        if (in.staticIp && in.gatewayResolved)
        {
            gatewaySeen_ = true;
        }
        const uint32_t quiet = now - lastRx_;
        const bool silent = in.link && quiet >= (signature_ ? SILENT_FAST_MS : SILENT_MS);
        const bool healthy = in.link && in.hasIp && !(in.staticIp && silent);
        if (healthy)
        {
            if (!healthy_)
            {
                healthy_ = true;
                healthySince_ = now;
            }
            if ((streak_ || lostLink_) && now - healthySince_ >= HEALTHY_MS)
            {
                endStreak();
            }
            reason_ = Reason::None;
            return Action::None;
        }
        healthy_ = false;
        Reason r = Reason::None;
        if (in.link)
        {
            if (silent && (!in.staticIp || gatewaySeen_ || quiet >= STATIC_UNSEEN_MS))
            {
                r = Reason::Silent;
            }
            else if (!in.staticIp && !in.hasIp && now - since(linkSince_) >= NO_IP_MS)
            {
                r = Reason::NoIp;
            }
        }
        else if ((lostLink_ || streak_) && now - since(downSince_) >= DOWN_MS)
        {
            r = Reason::Down;
        }
        reason_ = r;
        if (r == Reason::None || in.resetRunning || (streak_ && now - lastAction_ < backoff_))
        {
            return Action::None;
        }
        lastAction_ = now;
        lastRx_ = now; // every reason counts again from the reset
        streak_++;
        phyResets_++;
        lastReason_ = r;
        if (r == Reason::Silent && in.staticIp && (streak_ >= 2 || !gatewaySeen_))
        {
            backoff_ = BACKOFF_MAX_MS; // a static link that a reset did not bring back (or never seen): rarely
        }
        else if (streak_ >= FAST_TRIES)
        {
            backoff_ = backoff_ >= BACKOFF_MAX_MS / 2 ? BACKOFF_MAX_MS : backoff_ * 2;
        }
        return Action::ResetPhy;
    }

    uint32_t phyResets() const { return phyResets_; }
    uint32_t streak() const { return streak_; }
    bool signature() const { return signature_; }
    uint32_t backoffMs() const { return backoff_; }
    Reason reason() const { return reason_; }
    Reason lastReason() const { return lastReason_; }
    static const char *reasonName(Reason r)
    {
        switch (r)
        {
        case Reason::Silent:
            return "link up, nothing received";
        case Reason::NoIp:
            return "link up, no address";
        case Reason::Down:
            return "link down after a lost link";
        default:
            return "healthy";
        }
    }

private:
    // A state's time counts from its start or the last reset, whichever is later
    uint32_t since(uint32_t t) const { return streak_ && (int32_t)(lastAction_ - t) > 0 ? lastAction_ : t; }

    void endStreak()
    {
        streak_ = 0;
        backoff_ = BACKOFF_FIRST_MS;
        lostLink_ = false;
    }

    bool started_ = false, link_ = false, wasUp_ = false, lostLink_ = false, gatewaySeen_ = false;
    bool healthy_ = false, signature_ = false, downByReset_ = false;
    uint32_t ownSeen_ = 0;
    uint32_t rxSeen_ = 0, lastRx_ = 0, linkSince_ = 0, downSince_ = 0, healthySince_ = 0;
    uint32_t lastAction_ = 0, backoff_ = BACKOFF_FIRST_MS, streak_ = 0, phyResets_ = 0;
    Reason reason_ = Reason::None, lastReason_ = Reason::None;
};

} // namespace EthRecovery
