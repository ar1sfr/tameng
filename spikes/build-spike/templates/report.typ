// The data is read as JSON (ADR-007 D2), never interpolated into markup.
#let data = json("data.json")
#set page(paper: "a4")
#set text(font: "Libertinus Serif", 11pt)
= Tameng build spike
Project: #data.project

#for f in data.findings [
  - *#f.title* — #raw(f.snippet)
]
