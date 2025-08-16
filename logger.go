package loxs

import (
	"fmt"
)

var (
	INFO = fmt.Sprintf("[%sINFO%s]", Cyan, Reset)
	ERRO = fmt.Sprintf("[%sERRO%s]", Red, Reset)
	DEBU = fmt.Sprintf("[%sDEBU%s]", Yellow, Reset)
	FATAL = fmt.Sprintf("[%sFATAL%s]", RedBg, Reset)

	Arrow = fmt.Sprintf("[%s→%s]", Cyan, Reset)
	Check = fmt.Sprintf("[%s✓%s]", Green, Reset)
	Cross = fmt.Sprintf("[%s✗%s]", Red, Reset)
)


func Print(status string, message string) {
	fmt.Println(status, message, Reset)
}

func Status(status string, message string) {	
	
	switch status {
	case INFO:
		Print(INFO, message)
	case ERRO:
		Print(ERRO, message)
	case DEBU:
		Print(DEBU, message)
	case FATAL:
		Print(FATAL, message)
	}

}