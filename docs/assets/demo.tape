# The README's demo. Recorded against a real microVM by `make demo`
# (scripts/demo.sh), which prepares the sandbox and runs `vhs` on this file.

Output docs/assets/demo.gif

Require sbx

Set Shell bash
Set FontFamily "IBM Plex Mono"
Set FontSize 20
Set Width 1280
Set Height 720
Set Padding 32
Set Margin 24
Set MarginFill "#353534"
Set BorderRadius 12
Set WindowBar Rings
Set WindowBarSize 36
Set TypingSpeed 28ms
Set Theme { "name": "SHE BASH", "background": "#000000", "foreground": "#FFFFFF", "cursor": "#73EF4B", "selection": "#353534", "black": "#000000", "brightBlack": "#8A8A89", "red": "#FF6B6B", "brightRed": "#FF6B6B", "green": "#73EF4B", "brightGreen": "#73EF4B", "yellow": "#D1D1D1", "brightYellow": "#FFFFFF", "blue": "#D1D1D1", "brightBlue": "#FFFFFF", "magenta": "#D1D1D1", "brightMagenta": "#FFFFFF", "cyan": "#D1D1D1", "brightCyan": "#FFFFFF", "white": "#D1D1D1", "brightWhite": "#FFFFFF" }
Set WaitPattern /\$$/
Set WaitTimeout 60s

Hide
Type `export PS1='\[\e[38;2;115;239;75m\]\$\[\e[0m\] ' TIMEFORMAT='resumed in %2Rs'; cd "$DEMO_DIR"; clear`
Enter
Wait
Show

Type@12ms "# One microVM per agent: its own kernel, disk, network and Docker."
Enter
Type "sbx run claude . -- --version"
Sleep 400ms
Enter
Wait
Sleep 1.2s

Type "sbx exec webapp-claude -- uname -sr"
Enter
Wait
Sleep 1.5s

Type@12ms "# Your API key stays on the Mac. The agent only ever sees a placeholder."
Enter
Type "sbx exec webapp-claude -- printenv ANTHROPIC_API_KEY"
Enter
Wait
Sleep 2s

Type@12ms "# The network is deny-by-default."
Enter
Type "sbx exec webapp-claude -- curl -sSI https://api.github.com | head -1"
Enter
Wait
Sleep 1s
Type "sbx exec webapp-claude -- curl -sS https://evil.example.com"
Enter
Wait
Sleep 1s
Type "sbx exec webapp-claude -- curl -sS http://169.254.169.254/"
Enter
Wait
Sleep 2s

Type "sbx exec webapp-claude -- docker run --rm hello-world | grep Hello"
Enter
Wait
Sleep 1.5s

Type@12ms "# sbx stop saves the VM. sbx start resumes it where it was."
Enter
Type "sbx stop webapp-claude && time sbx start webapp-claude"
Enter
Wait
Sleep 4s
