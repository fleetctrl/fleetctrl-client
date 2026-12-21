package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"time"

	"KiskaLE/RustDesk-ID/internal/desktop"
	ipcclient "KiskaLE/RustDesk-ID/internal/ipc/client"
	"KiskaLE/RustDesk-ID/internal/ipc/protocol"
)

func enrollCommand(args []string) error {
	flags := flag.NewFlagSet("fleetctrl enroll", flag.ContinueOnError)
	endpoint := flags.String("url", "", "Adresa Hubu (výchozí je uložená adresa)")
	key := flags.String("key", "", "Registrační klíč, - pro čtení ze standardního vstupu. Bez klíče se otevře prohlížeč.")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if flags.NArg() != 0 {
		return errors.New("Použití: fleetctrl enroll [--url URL] [--key KLÍČ]")
	}
	var emptyKey bool
	flags.Visit(func(f *flag.Flag) {
		if f.Name == "key" && strings.TrimSpace(*key) == "" {
			emptyKey = true
		}
	})
	if emptyKey {
		return errors.New("Chybí registrační klíč.")
	}
	if !ipcclient.Elevated() {
		return errors.New("Spusťte terminál jako správce Windows.")
	}
	client := ipcclient.New()
	var state protocol.EnrollmentStatus
	if err := client.Call(context.Background(), "get_enrollment", nil, &state); err != nil {
		return err
	}
	if state.Phase == "enrolled" {
		return errors.New("Tento počítač už je registrovaný u " + state.ServerURL)
	}
	stdin := bufio.NewScanner(os.Stdin)
	if *key == "-" {
		if !stdin.Scan() || strings.TrimSpace(stdin.Text()) == "" {
			return errors.New("Chybí registrační klíč na standardním vstupu.")
		}
		*key = strings.TrimSpace(stdin.Text())
	}
	if *endpoint == "" && state.ServerURL == "" {
		fmt.Fprint(os.Stderr, "Adresa Hubu: ")
		if !stdin.Scan() || strings.TrimSpace(stdin.Text()) == "" {
			return errors.New("Zadejte adresu Hubu pomocí --url.")
		}
		*endpoint = strings.TrimSpace(stdin.Text())
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	if state.Phase == "starting" || state.Phase == "pending" || state.Phase == "saving" {
		if *key != "" || *endpoint != "" {
			return errors.New("Registrace již probíhá. Pro zobrazení stavu spusťte fleetctrl enroll bez parametrů.")
		}
	} else {
		params := protocol.EnrollParams{URL: *endpoint, Key: *key}
		if err := client.Call(context.Background(), "start_enrollment", params, &state); err != nil {
			return err
		}
	}
	attempt := state.Attempt
	fmt.Printf("Počítač %s • %s\n", state.Name, state.ServerURL)
	opened := false
	lastMessage := ""
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		if state.Attempt != attempt {
			return errors.New("Původní žádost již není aktivní.")
		}
		if state.Message != "" && state.Message != lastMessage && (state.Phase == "starting" || state.Phase == "saving") {
			fmt.Fprintln(os.Stderr, state.Message)
			lastMessage = state.Message
		}
		switch state.Phase {
		case "enrolled":
			fmt.Println("Registrace byla dokončena.")
			return nil
		case "failed", "cancelled":
			return errors.New(state.Message)
		case "pending":
			if !opened {
				fmt.Printf("Zkontrolujte název počítače a v prohlížeči zadejte kód %s (platí do %s).\n%s\n", state.Code, time.UnixMilli(state.ExpiresAt).Format("15:04:05"), state.URI)
				if desktop.OpenBrowser(state.URI) != nil {
					fmt.Fprintln(os.Stderr, "Otevřete uvedený odkaz na důvěryhodném zařízení.")
				}
				opened = true
			}
		}
		select {
		case <-ctx.Done():
			if err := client.Call(context.Background(), "cancel_enrollment", protocol.CancelParams{Attempt: attempt}, &state); err != nil {
				return err
			}
			return errors.New("Registrace byla přerušena.")
		case <-ticker.C:
			var next protocol.EnrollmentStatus
			if err := client.Call(context.Background(), "get_enrollment", nil, &next); err != nil {
				return err
			}
			state = next
		}
	}
}
