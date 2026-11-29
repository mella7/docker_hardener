// Command termsvg turns coloured terminal output into an SVG "screenshot"
// for the README, so the demo images are generated from real output:
//
//	FORCE_COLOR=1 docker-hardener lint x | go run ./hack/termsvg -cmd "docker-hardener lint x" > demo.svg
//
// It understands the handful of SGR codes docker-hardener emits.
package main

import (
	"bufio"
	"flag"
	"fmt"
	"html"
	"os"
	"regexp"
	"strings"
	"unicode/utf8"
)

const (
	fontSize   = 14
	charWidth  = 8.43 // advance width of a 14px monospace glyph
	lineHeight = 19
	padX       = 18
	padTop     = 46
	padBottom  = 18
	bg         = "#1e222a"
	fg         = "#d7dae0"
)

var palette = map[string]string{
	"31": "#ef596f", // red
	"32": "#89ca78", // green
	"33": "#e5c07b", // yellow
	"35": "#d55fde", // magenta
	"36": "#2bbac5", // cyan
}

var sgrRe = regexp.MustCompile("\x1b\\[([0-9;]*)m")

type style struct {
	color     string
	bold, dim bool
}

type span struct {
	text string
	st   style
}

func parseLine(line string) []span {
	var (
		out []span
		cur style
	)
	rest := line
	for {
		loc := sgrRe.FindStringSubmatchIndex(rest)
		if loc == nil {
			if rest != "" {
				out = append(out, span{rest, cur})
			}
			return out
		}
		if loc[0] > 0 {
			out = append(out, span{rest[:loc[0]], cur})
		}
		for _, code := range strings.Split(rest[loc[2]:loc[3]], ";") {
			switch code {
			case "", "0":
				cur = style{}
			case "1":
				cur.bold = true
			case "2":
				cur.dim = true
			default:
				if c, ok := palette[code]; ok {
					cur.color = c
				}
			}
		}
		rest = rest[loc[1]:]
	}
}

func main() {
	cmd := flag.String("cmd", "", "command line shown at the top, after a $ prompt")
	title := flag.String("title", "", "window title (default: the command)")
	flag.Parse()
	if *title == "" {
		*title = *cmd
	}

	var lines [][]span
	if *cmd != "" {
		lines = append(lines, []span{{"$ ", style{color: palette["32"], bold: true}}, {*cmd, style{bold: true}}})
	}
	sc := bufio.NewScanner(os.Stdin)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		lines = append(lines, parseLine(strings.TrimRight(sc.Text(), " ")))
	}
	if err := sc.Err(); err != nil {
		fmt.Fprintln(os.Stderr, "termsvg:", err)
		os.Exit(1)
	}
	for len(lines) > 0 && len(lines[len(lines)-1]) == 0 {
		lines = lines[:len(lines)-1]
	}

	cols := 60
	for _, l := range lines {
		n := 0
		for _, s := range l {
			n += utf8.RuneCountInString(s.text)
		}
		cols = max(cols, n)
	}
	width := int(float64(cols)*charWidth) + 2*padX
	height := padTop + len(lines)*lineHeight + padBottom

	w := bufio.NewWriter(os.Stdout)
	fmt.Fprintf(w, `<svg xmlns="http://www.w3.org/2000/svg" width="%d" height="%d" viewBox="0 0 %d %d">`+"\n", width, height, width, height)
	fmt.Fprintf(w, `<rect width="%d" height="%d" rx="10" fill="%s"/>`+"\n", width, height, bg)
	fmt.Fprintln(w, `<circle cx="20" cy="18" r="6" fill="#ff5f56"/><circle cx="40" cy="18" r="6" fill="#ffbd2e"/><circle cx="60" cy="18" r="6" fill="#27c93f"/>`)
	fmt.Fprintf(w, `<text x="%d" y="22" text-anchor="middle" fill="#7b8494" font-family="ui-monospace,SFMono-Regular,Menlo,Consolas,monospace" font-size="12">%s</text>`+"\n", width/2, html.EscapeString(*title))
	fmt.Fprintf(w, `<g font-family="ui-monospace,SFMono-Regular,Menlo,Consolas,'Liberation Mono',monospace" font-size="%d" xml:space="preserve">`+"\n", fontSize)
	for i, l := range lines {
		y := padTop + i*lineHeight + fontSize
		fmt.Fprintf(w, `<text x="%d" y="%d">`, padX, y)
		for _, s := range l {
			color := fg
			if s.st.color != "" {
				color = s.st.color
			}
			attrs := fmt.Sprintf(` fill="%s"`, color)
			if s.st.bold {
				attrs += ` font-weight="bold"`
			}
			if s.st.dim {
				attrs += ` fill-opacity="0.55"`
			}
			fmt.Fprintf(w, `<tspan%s>%s</tspan>`, attrs, html.EscapeString(s.text))
		}
		fmt.Fprintln(w, `</text>`)
	}
	fmt.Fprintln(w, "</g>\n</svg>")
	if err := w.Flush(); err != nil {
		fmt.Fprintln(os.Stderr, "termsvg:", err)
		os.Exit(1)
	}
}
