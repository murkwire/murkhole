[![Contributors][contributors-shield]][contributors-url]
[![Issues][issues-shield]][issues-url]
[![3-CLAUSE BSD LICENSE][license-shield]][license-url]

<br />
<div align="center">
  <a href="https://github.com/murkwire/murkhole">
    <img src="branding/murkwire.svg" alt="Murkwire Logo" width="120" height="120">
  </a>

<h3 align="center">Murkhole</h3>

  <p align="center">
   Murkhole is a DNS blocker like <code>Pi-hole</code>, but built to run on a single device rather than network-wide.
  </p>
</div>

<!-- USAGE -->
## Usage

You need [Rust](https://rustup.rs) and curl. Download a blocklist, then start Murkhole:

```bash
cargo run --release -- update
cargo run --release
```

To see whether a domain is blocked, and why:

```bash
cargo run --release -- check ads.example.com
```

<!-- CONTRIBUTING -->
## Contributing

Contributions are what make the open source community such an amazing place to learn, inspire, and create. Any contributions you make are **greatly appreciated**.

If you have a suggestion that would make this better, please fork the repo and create a pull request. You can also simply open an issue with the tag "enhancement".
Don't forget to give the project a star! Thanks again!

1. Fork the Project
2. Create your Feature Branch (`git checkout -b feature/AmazingFeature`)
3. Commit your Changes (`git commit -m 'Add some AmazingFeature'`)
4. Push to the Branch (`git push origin feature/AmazingFeature`)
5. Open a Pull Request

### AI + LLM Policy

If you decide to use an LLM to assist you in your contribution, we should not be able to tell that you have used AI.
This doesn't mean you should hide it, but rather you have reviewed all code generated to be the same quality as human-written
code.

Other than that, your contribution will be treated the exact same as any other contribution.


### Top contributors:

<a href="https://github.com/murkwire/murkhole/graphs/contributors">
  <img src="https://contrib.rocks/image?repo=murkwire/murkhole" alt="contrib.rocks image" />
</a>

<!-- ACKNOWLEDGMENTS -->
## Acknowledgments

* [Pi-hole](https://github.com/pi-hole/pi-hole) | Inspired this project
* [StevenBlack/hosts](https://github.com/StevenBlack/hosts) | Provides the default blocklist

[contributors-shield]: https://img.shields.io/github/contributors/murkwire/murkhole.svg?style=for-the-badge
[contributors-url]: https://github.com/murkwire/murkhole/graphs/contributors
[issues-shield]: https://img.shields.io/github/issues/murkwire/murkhole.svg?style=for-the-badge
[issues-url]: https://github.com/murkwire/murkhole/issues
[license-shield]: https://img.shields.io/github/license/murkwire/murkhole.svg?style=for-the-badge
[license-url]: https://github.com/murkwire/murkhole/blob/main/LICENSE
