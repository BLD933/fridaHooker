#!/system/bin/sh
# hud_device.sh -- drive the in-phone HUD from a shell (device side).
#
#   sh hud_device.sh log [N]     tail the HUD log
#   sh hud_device.sh status      last status lines only
#   sh hud_device.sh off         disable drawing immediately (kill switch)
#   sh hud_device.sh on          re-enable drawing
#   sh hud_device.sh mode WORDS  set the draw mode: solver path verdict both all off
#   sh hud_device.sh clear       truncate the log
#   sh hud_device.sh watch       follow the log until Ctrl-C
#
# The payload reads <dir>/hud.mode once a second and re-reads <dir>/hud.off for the
# kill switch, so neither requires restarting the game.
#
# The payload reads <dir>/hud.off once a second; creating it stops all drawing
# without touching the hook, so the game keeps running normally.

PKG=com.miniclip.eightballpool
DIR=/data/data/$PKG
LOG=$DIR/hud.log

case "$1" in
  log)    tail -n "${2:-40}" "$LOG" ;;
  status) grep -E 'scan:|snap:|hook:|gl:' "$LOG" | tail -n "${2:-20}" ;;
  off)    : > "/data/local/tmp/hud.off"; echo "hud: drawing off" ;;
  on)     rm -f "/data/local/tmp/hud.off"; echo "hud: drawing on" ;;
  mode)   shift; printf '%s' "$*" > "/data/local/tmp/hud.mode"; echo "hud: mode -> $*" ;;
  clear)  : > "$LOG"; echo "hud: log cleared" ;;
  watch)  tail -f "$LOG" ;;
  *)      sed -n '2,16p' "$0" ;;
esac
