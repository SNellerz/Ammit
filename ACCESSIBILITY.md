# Accessibility

We want everyone to be able to use ammit and its documentation. We aim for
[WCAG 2.2](https://www.w3.org/TR/WCAG22/) level AA on the documentation site. We
have not had a formal audit, so we do not claim that the site conforms.

## Command line

- **Colour is optional.** Severities and statuses are always written as words. Use
  `--no-color`, or set `NO_COLOR=1`, to turn colour off. It is also off when you
  send output to a file or another program.
- **Plain, structured output.** The default text view uses box-drawing characters
  that a screen reader may read aloud. Use `--format json` for output without them:

  ```bash
  ammit audit api --format json
  ```

- **No mouse or prompts.** Every command runs from the keyboard with flags.
- **Usage bars** in `ammit stats` also show the percentage as a number.

## Documentation site

- Light and dark themes follow your system setting, and you can switch between them.
- Body text and links meet the AA contrast ratio in both themes.
- Links and buttons show a visible outline when you reach them by keyboard.
- Animation is reduced if your system asks for less motion.
- Search opens from a labelled button and closes with Escape.

## Known problems

- Keyboard focus can leave the open search window and move to the page behind it.
- Focus does not return to the search button when search closes.
- The `/` shortcut for search cannot be turned off. This can affect people who use
  speech input.
- In the light theme, the accent colour on panels is slightly below the AA contrast
  ratio for small text (4.26:1, where 4.5:1 is needed).
- We have not tested the site with screen readers.

## Report a barrier

[Open a bug report](https://github.com/SNellerz/Ammit/issues/new/choose) and tell us:

- the page or command;
- what you were trying to do;
- your browser or terminal, and any assistive technology you use.

You do not need to know the technical cause.

## Contributing

- Never use colour alone to show meaning.
- Give images useful alternative text, or empty text if they are decorative.
- Use headings in order, and link text that makes sense on its own.
- Check website changes with the keyboard only, in both themes.

Last reviewed: 28 December 2026.
