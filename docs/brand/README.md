# SSHable Brand Kit

The brand for **SSHable**, the small local app that remembers how to sign in to every machine in your homelab and keeps an SSH connection open for each host you switch on.

The logo is **Key Prompt**: a shell prompt whose underscore is a key, in bone and phosphor lime on a dark pine rounded square. Type ssh, and you are already in.

## What's Inside

- `logo/svg` and `logo/png`: every form of the logo.
  - `sshable-icon`: the mark on its dark pine tile, the default. `-on-dark` is for very dark backgrounds, `-light` is the light tile for light surfaces.
  - `sshable-lockup`: icon plus wordmark. Use this wherever there is room. `-white` is for dark backgrounds.
  - `sshable-wordmark`: "SSHable" alone, in Inter Display Bold converted to outlines (no font needed). `-white` is for dark backgrounds.
  - `sshable-monochrome`: one colour on transparent, for themed icons, pinned tabs and print. `-white` is for dark backgrounds.
- `icons`: PNGs from 16 to 1024 px (`icon-*`) and on the light tile (`icon-light-*`), `favicon.ico` (16, 32, 48), `favicon.svg` and `favicon-dark.svg`, `apple-touch-icon-180.png`, `android-chrome-192.png` and `-512.png`, `maskable-192.png` and `-512.png`, `monochrome-432.png`, and a `site.webmanifest`.
- `social`: `github-avatar-500` and `banner-1280x640` (repo social preview, README header), plus a dark banner.
- `colors`: `palette.css` (CSS variables as light-dark() pairs), `tokens.json`, `palette.svg` and `palette.png`.

## Quick Use

Repo social preview: Settings, General, Social preview, upload `social/banner-1280x640.png`.

README header:

```html
<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/brand/logo/svg/sshable-lockup-white.svg">
    <img alt="SSHable" src="docs/brand/logo/svg/sshable-lockup.svg" width="280">
  </picture>
</p>
```

Website `<head>`:

```html
<link rel="icon" href="/favicon.ico" sizes="any">
<link rel="icon" href="/favicon.svg" type="image/svg+xml">
<link rel="apple-touch-icon" href="/apple-touch-icon-180.png">
<link rel="manifest" href="/site.webmanifest">
```

## Colours

Contrast is WCAG 2.x, against the canvas for text tokens and against accent-strong for on-accent.

| Token | Light | Dark | Use | Contrast |
| --- | --- | --- | --- | --- |
| canvas | #F2F4F1 | #0F1412 | Page background | |
| surface | #FFFFFF | #18201C | Host rows, panels | |
| line | #D9DED9 | #2B342F | Dividers | |
| fg | #16201B | #EAF2E3 | Body text, titles | 15.1 / 16.2 |
| muted | #525B55 | #A9B3AC | Secondary text | 6.4 / 8.6 |
| accent | #9BE564 | #9BE564 | Connected lights, the key (shapes only) | |
| accent-strong | #2F5E16 | #9BE564 | Primary button fill | |
| on-accent | #FFFFFF | #0F1412 | Text on accent-strong | 7.7 / 12.2 |
| accent-text | #3E7A1E | #9BE564 | Links, active tab | 4.7 / 12.2 |
| locked | #9A5B00 | #F2C14E | Store locked | 4.9 / 11.1 |
| danger | #A8322A | #F0918A | Connection lost, errors | 6.0 / 8.1 |

## Fonts

Sora for headings and Inter for body text. The wordmark is Inter Display Bold, already outlined. All are under the SIL Open Font License; ship them as local `woff2` files in the app rather than loading them from a font service.

## Rules

- Clear space around the icon is at least a quarter of its width.
- Smallest sizes: icon 16 px (use the favicon files at 32 px and below), lockup 120 px wide.
- The prompt is bone and the key is lime. Don't swap them, add a cursor or animate the logo file.
- In text, write "SSHable" with SSH in capitals.
- Use the files as they are: no stretching, rotating, outlines, shadows or gradients.
- On dark backgrounds use the on-dark icon and the `-white` lockup and wordmark.

## Trademark

The SSHable™ name and logo are trademarks of this project. The repository's license does not cover them or the image files in this folder, and nobody may use them for another project. See [TRADEMARKS.md](../../TRADEMARKS.md).
