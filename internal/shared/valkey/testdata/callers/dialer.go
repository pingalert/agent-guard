package fixture

import "fmt"

func dial() {
	_ = []string{"AUTH", "pw"}
	fmt.Printf("*2\r\n$4\r\nAUTH\r\n$%d\r\n%s\r\n", 2, "pw")
}
