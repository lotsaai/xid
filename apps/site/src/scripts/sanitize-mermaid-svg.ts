import DOMPurify from 'dompurify'

export function sanitizeMermaidSvg(svg: string): DocumentFragment {
  const fragment = DOMPurify.sanitize(svg, {
    ADD_TAGS: ['foreignobject'],
    ADD_ATTR: ['dominant-baseline'],
    HTML_INTEGRATION_POINTS: { foreignobject: true },
    RETURN_DOM_FRAGMENT: true,
  })
  if (fragment === null) throw new TypeError('Mermaid SVG could not be sanitized')
  return fragment
}
