# Introduction

Network Monitor Security is a Linux-focused, defensive network monitoring tool
written in Rust. It passively observes traffic and wireless frames, tracks
flows, identifies configured outbound-country alerts, fingerprints devices,
and routes alerts to notification backends.

The project is licensed under **GPL-3.0-or-later**. It is intentionally
defensive: it does not inject packets, transmit deauthentication frames, jam,
exploit systems, or perform WiFi disruption.

> **Alpha warning:** This is an alpha of an alpha. Use the software at your
> own risk. The responsibility is not mine if anything goes wrong. Review all
> configuration and generated firewall rules before use.
