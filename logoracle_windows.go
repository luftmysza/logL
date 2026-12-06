//go:build windows

// logoracle (Windows) - odpowiednik wersji linuxowej (journald -> SQLite),
// który czyta Dziennik zdarzeń Windows (Event Log) przez wevtapi.dll
// i zapisuje dane do tych samych tabel i kolumn.
//
// Uruchomienie:
//
//	go mod tidy
//	go run logoracle_windows.go
//	go run logoracle_windows.go -channels "Application,System,Security"
//
// Odczyt kanału Security wymaga uruchomienia jako Administrator.
package main

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"flag"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	_ "modernc.org/sqlite"
)

const DBPath string = "data/logoracle.db"

// ProviderName odpowiada wartości "journald" z wersji linuxowej:
// trafia do events.provider oraz ingestion_state.source.
const ProviderName string = "windows_eventlog"

const (
	CRITICAL byte = iota + 1
	ERROR
	WARNING
	INFORMATION
	VERBOSE
	UNCLASSIFIED = 255
)

// Stałe Windows Event Log API.
const (
	evtQueryChannelPath      = 0x1
	evtQueryForwardDirection = 0x100
	evtQueryReverseDirection = 0x200
	evtRenderEventXml        = 1
	evtFormatMessageEvent    = 1
	evtInfinite              = 0xFFFFFFFF
	evtBatchSize             = 128
)

var (
	wevtapi                      = windows.NewLazySystemDLL("wevtapi.dll")
	procEvtQuery                 = wevtapi.NewProc("EvtQuery")
	procEvtNext                  = wevtapi.NewProc("EvtNext")
	procEvtRender                = wevtapi.NewProc("EvtRender")
	procEvtClose                 = wevtapi.NewProc("EvtClose")
	procEvtOpenPublisherMetadata = wevtapi.NewProc("EvtOpenPublisherMetadata")
	procEvtFormatMessage         = wevtapi.NewProc("EvtFormatMessage")

	kernel32           = windows.NewLazySystemDLL("kernel32.dll")
	procGetTickCount64 = kernel32.NewProc("GetTickCount64")
)

// ----------------------------------------------------------------------------- typy

type xmlData struct {
	Name  string `xml:"Name,attr"`
	Value string `xml:",chardata"`
}

// xmlEvent to zdarzenie wyrenderowane przez EvtRender (EvtRenderEventXml).
type xmlEvent struct {
	System struct {
		Provider struct {
			Name            string `xml:"Name,attr"`
			EventSourceName string `xml:"EventSourceName,attr"`
		} `xml:"Provider"`
		EventID     int `xml:"EventID"`
		Level       int `xml:"Level"`
		TimeCreated struct {
			SystemTime string `xml:"SystemTime,attr"`
		} `xml:"TimeCreated"`
		EventRecordID int64 `xml:"EventRecordID"`
		Execution     struct {
			ProcessID int64 `xml:"ProcessID,attr"`
		} `xml:"Execution"`
		Channel  string `xml:"Channel"`
		Computer string `xml:"Computer"`
	} `xml:"System"`
	EventData struct {
		Data []xmlData `xml:"Data"`
	} `xml:"EventData"`
}

// WinEventRaw odpowiada JournaldLog z wersji linuxowej.
type WinEventRaw struct {
	Channel string
	Event   xmlEvent
	Message string
}

// BootInfo zawiera czasy startów (ID 12) i zamknięć (ID 13) systemu
// z Microsoft-Windows-Kernel-General.
type BootInfo struct {
	Starts    []time.Time
	Shutdowns []time.Time
}

type Event struct {
	Provider    string
	Timestamp   time.Time
	Host        string
	Application *Application
	Severity    byte
	Message     string
	Boot        *BootEntry
	PID         int64
	Cursor      string
}

type Application struct {
	ID   int64
	Name string
}

type BootEntry struct {
	ID       int64
	GUID     string
	TimeFrom time.Time
	TimeTo   time.Time
}

type UnitOfWork struct {
	Events       []Event
	Applications []*Application
	BootEntries  []*BootEntry
	LastCursor   string
	Provider     string
}

type InputBatch struct {
	Logs       []WinEventRaw
	Boots      BootInfo
	LastRecord map[string]int64 // ostatni EventRecordID per kanał
}

type Store struct {
	db *sql.DB
}

type PipelineCtx struct {
	store    *Store
	provider string
}

type SQLQuery struct {
	Select  string
	From    string
	Where   string
	OrderBy string
	Limit   string
}

// ----------------------------------------------------------------------------- main

func main() {
	channelsFlag := flag.String("channels", "Application,System",
		"lista kanałów Dziennika zdarzeń oddzielona przecinkami")
	flag.Parse()

	if err := runWindowsPipeline(splitChannels(*channelsFlag)); err != nil {
		log.Fatal(err)
	}
}

func splitChannels(value string) []string {
	var channels []string
	for _, part := range strings.Split(value, ",") {
		if part = strings.TrimSpace(part); part != "" {
			channels = append(channels, part)
		}
	}
	return channels
}

func runWindowsPipeline(channels []string) error {
	if len(channels) == 0 {
		return errors.New("ERROR :: no channels given")
	}

	if err := os.MkdirAll(filepath.Dir(DBPath), 0755); err != nil {
		return fmt.Errorf("ERROR :: creating database directory :: %w", err)
	}

	db, err := OpenDatabase(DBPath)
	if err != nil {
		return err
	}
	defer func() {
		_ = db.Close()
	}()

	if err := createSchemaIfNotExists(db); err != nil {
		return fmt.Errorf("ERROR :: initializing database schema :: %w", err)
	}

	ctx := &PipelineCtx{
		store:    &Store{db: db},
		provider: ProviderName,
	}

	state, err := ctx.getIngestionState()
	if err != nil {
		return err
	}

	batch, err := extractWindowsEvents(channels, state)
	if err != nil {
		return err
	}

	unitOfWork, err := ctx.normalizeWindowsLogs(batch)
	if err != nil {
		return err
	}

	unitOfWork.Provider = ctx.provider

	// Windows nie ma jednego kursora jak journald, więc w ingestion_state.last_cursor
	// trzymamy JSON: {"Application": <ostatni EventRecordID>, "System": ...}
	for channel, last := range batch.LastRecord {
		state[channel] = last
	}
	if len(batch.LastRecord) > 0 {
		encoded, err := json.Marshal(state)
		if err != nil {
			return fmt.Errorf("ERROR :: encoding ingestion state :: %w", err)
		}
		unitOfWork.LastCursor = string(encoded)
	}

	if err := ctx.store.persistBatch(unitOfWork); err != nil {
		return err
	}

	log.Printf("INFO :: ingested %d events, %d boot sessions", len(unitOfWork.Events), len(unitOfWork.BootEntries))
	return nil
}

func (c *PipelineCtx) getIngestionState() (map[string]int64, error) {
	state := make(map[string]int64)

	cursorSlice, err := ReadTableRows(
		c.store,
		SQLQuery{
			Select:  "last_cursor",
			From:    "ingestion_state",
			Where:   fmt.Sprintf("source = '%s'", c.provider),
			OrderBy: "updated_at DESC",
			Limit:   "1",
		},
		func(rows *sql.Rows) (string, error) {
			var cursor string

			if err := rows.Scan(&cursor); err != nil {
				return "", err
			}

			return cursor, nil
		},
	)
	if err != nil {
		return nil, err
	}
	if len(cursorSlice) < 1 || cursorSlice[0] == "" {
		return state, nil
	}

	if err := json.Unmarshal([]byte(cursorSlice[0]), &state); err != nil {
		return nil, fmt.Errorf("ERROR :: invalid ingestion state %q :: %w", cursorSlice[0], err)
	}
	return state, nil
}

// ----------------------------------------------------------------------------- extract

func extractWindowsEvents(channels []string, state map[string]int64) (InputBatch, error) {
	batch := InputBatch{LastRecord: make(map[string]int64)}

	formatter := newMessageFormatter()
	defer formatter.Close()

	succeeded := 0
	for _, channel := range channels {
		events, last, err := readChannel(channel, state[channel], formatter)
		if err != nil {
			log.Printf("WARNING :: skipping channel %q :: %v", channel, err)
			continue
		}
		succeeded++
		batch.Logs = append(batch.Logs, events...)
		batch.LastRecord[channel] = last
	}
	if succeeded == 0 {
		return batch, errors.New("ERROR :: none of the channels could be read")
	}

	boots, err := extractBootInfo()
	if err != nil {
		log.Printf("WARNING :: reading boot events failed, using current uptime only :: %v", err)
	}
	batch.Boots = boots

	return batch, nil
}

// readChannel zwraca zdarzenia nowsze niż EventRecordID == after (od najstarszych)
// oraz największy odczytany EventRecordID.
func readChannel(channel string, after int64, formatter *messageFormatter) ([]WinEventRaw, int64, error) {
	// Po wyczyszczeniu dziennika EventRecordID zaczyna się od nowa,
	// więc zapamiętany kursor byłby większy niż najnowszy wpis.
	if after > 0 {
		latest, err := latestRecordID(channel)
		if err != nil {
			return nil, after, err
		}
		if latest < after {
			after = 0
		}
	}

	query := fmt.Sprintf("*[System[EventRecordID > %d]]", after)
	resultSet, err := evtQuery(channel, query, evtQueryChannelPath|evtQueryForwardDirection)
	if err != nil {
		return nil, after, err
	}
	defer evtClose(resultSet)

	var events []WinEventRaw
	last := after
	handles := make([]uintptr, evtBatchSize)

	for {
		n, err := evtNext(resultSet, handles)
		if err != nil {
			return nil, after, err
		}
		if n == 0 {
			return events, last, nil
		}

		var batchErr error
		for _, handle := range handles[:n] {
			if batchErr == nil {
				raw, err := formatter.render(channel, handle)
				if err != nil {
					batchErr = err
				} else {
					events = append(events, raw)
					if id := raw.Event.System.EventRecordID; id > last {
						last = id
					}
				}
			}
			evtClose(handle)
		}
		if batchErr != nil {
			return nil, after, batchErr
		}
	}
}

func latestRecordID(channel string) (int64, error) {
	resultSet, err := evtQuery(channel, "*", evtQueryChannelPath|evtQueryReverseDirection)
	if err != nil {
		return 0, err
	}
	defer evtClose(resultSet)

	handles := make([]uintptr, 1)
	n, err := evtNext(resultSet, handles)
	if err != nil || n == 0 {
		return 0, err
	}
	defer evtClose(handles[0])

	event, err := renderEvent(handles[0])
	if err != nil {
		return 0, err
	}
	return event.System.EventRecordID, nil
}

// extractBootInfo odpowiada "journalctl --list-boots": Windows nie ma listy sesji,
// więc wyznaczamy ją ze zdarzeń startu (12) i zamknięcia (13) systemu.
func extractBootInfo() (BootInfo, error) {
	var info BootInfo

	query := "*[System[Provider[@Name='Microsoft-Windows-Kernel-General'] and (EventID=12 or EventID=13)]]"
	resultSet, err := evtQuery("System", query, evtQueryChannelPath|evtQueryForwardDirection)
	if err != nil {
		return info, err
	}
	defer evtClose(resultSet)

	handles := make([]uintptr, evtBatchSize)
	for {
		n, err := evtNext(resultSet, handles)
		if err != nil {
			return info, err
		}
		if n == 0 {
			return info, nil
		}

		for _, handle := range handles[:n] {
			event, err := renderEvent(handle)
			evtClose(handle)
			if err != nil {
				continue
			}

			created, err := time.Parse(time.RFC3339Nano, event.System.TimeCreated.SystemTime)
			if err != nil {
				continue
			}
			created = created.UTC()

			switch event.System.EventID {
			case 12:
				start := created
				for _, data := range event.EventData.Data {
					if data.Name == "StartTime" {
						if t, err := time.Parse(time.RFC3339Nano, strings.TrimSpace(data.Value)); err == nil {
							start = t.UTC()
						}
						break
					}
				}
				info.Starts = append(info.Starts, start)
			case 13:
				info.Shutdowns = append(info.Shutdowns, created)
			}
		}
	}
}

func currentBootFallback() time.Time {
	ms, _, _ := procGetTickCount64.Call()
	return time.Now().UTC().Add(-time.Duration(ms) * time.Millisecond)
}

// ----------------------------------------------------------------------------- normalize

func (c *PipelineCtx) normalizeWindowsLogs(batch InputBatch) (UnitOfWork, error) {
	var (
		applications map[string]*Application
		unitOfWork   UnitOfWork
		unknownBoot  *BootEntry
	)
	applications = make(map[string]*Application)

	host, err := os.Hostname()
	if err != nil || host == "" {
		host = "unknown"
	}

	boots := buildBootEntries(host, batch.Boots)
	unitOfWork.BootEntries = append(unitOfWork.BootEntries, boots...)

	for i, raw := range batch.Logs {
		sys := raw.Event.System

		appName := sys.Provider.EventSourceName
		if appName == "" {
			appName = sys.Provider.Name
		}
		if appName == "" {
			appName = "unknown"
		}

		app := applications[appName]
		if app == nil {
			app = &Application{Name: appName}
			applications[appName] = app
			unitOfWork.Applications = append(unitOfWork.Applications, app)
		}

		timestamp, err := time.Parse(time.RFC3339Nano, sys.TimeCreated.SystemTime)
		if err != nil {
			return unitOfWork,
				fmt.Errorf("ERROR :: Log entry %d features invalid timestamp %q - %w",
					i, sys.TimeCreated.SystemTime, err)
		}
		timestamp = timestamp.UTC()

		boot := findBoot(boots, timestamp)
		if boot == nil {
			// wpis sprzed najstarszego znanego startu (dziennik System mógł zostać obcięty)
			if unknownBoot == nil {
				unknownBoot = &BootEntry{
					GUID:     makeBootGUID(host, "unknown"),
					TimeFrom: timestamp,
					TimeTo:   timestamp,
				}
				unitOfWork.BootEntries = append(unitOfWork.BootEntries, unknownBoot)
			}
			if timestamp.Before(unknownBoot.TimeFrom) {
				unknownBoot.TimeFrom = timestamp
			}
			if timestamp.After(unknownBoot.TimeTo) {
				unknownBoot.TimeTo = timestamp
			}
			boot = unknownBoot
		}

		channel := sys.Channel
		if channel == "" {
			channel = raw.Channel
		}
		cursor := fmt.Sprintf("c=%s;r=%d;t=%d", channel, sys.EventRecordID, timestamp.UnixMicro())

		message := strings.ReplaceAll(strings.TrimSpace(raw.Message), "\r\n", "\n")
		if message == "" {
			message = fallbackMessage(raw.Event)
		}

		event := Event{
			Provider:    c.provider,
			Timestamp:   timestamp,
			Host:        sys.Computer,
			Application: app,
			Severity:    mapSeverity(sys.Level),
			Message:     message,
			Boot:        boot,
			PID:         sys.Execution.ProcessID,
			Cursor:      cursor,
		}
		unitOfWork.Events = append(unitOfWork.Events, event)
	}

	return unitOfWork, nil
}

// mapSeverity mapuje poziom zdarzenia (System/Level) na wartości używane w bazie.
// Mapowanie zgodne z opisem: 0,1,2 -> 1; 3 -> 2; 4 -> 3; 5,6 -> 4; 7 -> 5; reszta -> 255,
// przy czym 0 (LogAlways) również trafia na 255.
func mapSeverity(level int) byte {
	switch level {
	case 1, 2:
		return CRITICAL
	case 3:
		return ERROR
	case 4:
		return WARNING
	case 5, 6:
		return INFORMATION
	case 7:
		return VERBOSE
	default: // w tym 0
		return UNCLASSIFIED
	}
}

func fallbackMessage(event xmlEvent) string {
	parts := make([]string, 0, len(event.EventData.Data))
	for _, data := range event.EventData.Data {
		value := strings.TrimSpace(data.Value)
		if value == "" {
			continue
		}
		if data.Name != "" {
			parts = append(parts, data.Name+"="+value)
		} else {
			parts = append(parts, value)
		}
	}
	return strings.Join(parts, "; ")
}

// makeBootGUID tworzy stabilny identyfikator sesji (32 znaki hex, jak boot_id z journald),
// bo Windows nie udostępnia własnego BootID.
func makeBootGUID(host string, key string) string {
	sum := sha256.Sum256([]byte(host + "|" + key))
	return hex.EncodeToString(sum[:16])
}

func buildBootEntries(host string, info BootInfo) []*BootEntry {
	starts := append([]time.Time(nil), info.Starts...)
	if len(starts) == 0 {
		starts = []time.Time{currentBootFallback()}
	}
	sort.Slice(starts, func(i, j int) bool { return starts[i].Before(starts[j]) })

	unique := starts[:0]
	for _, start := range starts {
		if len(unique) == 0 || !start.Equal(unique[len(unique)-1]) {
			unique = append(unique, start)
		}
	}
	starts = unique

	entries := make([]*BootEntry, 0, len(starts))
	for i, start := range starts {
		var nextStart time.Time
		if i+1 < len(starts) {
			nextStart = starts[i+1]
		}

		// koniec sesji: ostatnie zamknięcie systemu w jej trakcie,
		// a gdy go brak (awaria) - start kolejnej sesji lub "teraz" dla bieżącej
		var stop time.Time
		for _, shutdown := range info.Shutdowns {
			if shutdown.Before(start) || (!nextStart.IsZero() && !shutdown.Before(nextStart)) {
				continue
			}
			if shutdown.After(stop) {
				stop = shutdown
			}
		}
		if stop.IsZero() {
			if !nextStart.IsZero() {
				stop = nextStart
			} else {
				stop = time.Now().UTC()
			}
		}

		entries = append(entries, &BootEntry{
			GUID:     makeBootGUID(host, start.UTC().Format(time.RFC3339Nano)),
			TimeFrom: start,
			TimeTo:   stop,
		})
	}
	return entries
}

// findBoot zwraca sesję, która rozpoczęła się najpóźniej przed ts (boots posortowane rosnąco).
func findBoot(boots []*BootEntry, ts time.Time) *BootEntry {
	i := sort.Search(len(boots), func(i int) bool { return boots[i].TimeFrom.After(ts) }) - 1
	if i < 0 {
		return nil
	}
	return boots[i]
}

// ----------------------------------------------------------------------------- persist

func (s *Store) persistBatch(unitOfWork UnitOfWork) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer func() {
		_ = tx.Rollback()
	}()

	for _, app := range unitOfWork.Applications {
		if err := persistApplication(tx, app); err != nil {
			return err
		}
	}

	for _, boot := range unitOfWork.BootEntries {
		if err := persistBoot(tx, boot); err != nil {
			return err
		}
	}

	stmt, err := tx.Prepare(`
			INSERT INTO events (
				provider,
				timestamp,
				host,
				application_id,
				severity,
				message,
				boot_id,
				pid,
				cursor
			)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT(cursor) DO NOTHING
		`)
	if err != nil {
		return err
	}
	defer func() {
		_ = stmt.Close()
	}()

	for _, event := range unitOfWork.Events {
		if err := persistEvent(stmt, event); err != nil {
			return err
		}
	}

	if unitOfWork.LastCursor != "" {
		if err := persistIngestionState(tx, unitOfWork.Provider, unitOfWork.LastCursor); err != nil {
			return err
		}
	}

	return tx.Commit()
}

func persistApplication(tx *sql.Tx, app *Application) error {
	_, err := tx.Exec(`
			INSERT INTO applications (name)
			VALUES (?)
			ON CONFLICT(name) DO NOTHING
		`, app.Name)
	if err != nil {
		return err
	}

	return tx.QueryRow(`
			SELECT id FROM applications WHERE name = ?
		`, app.Name).Scan(&app.ID)
}

func persistBoot(tx *sql.Tx, boot *BootEntry) error {
	_, err := tx.Exec(`
			INSERT INTO boots (guid, time_from, time_to)
			VALUES (?, ?, ?)
			ON CONFLICT(guid) DO UPDATE SET
				time_from = MIN(boots.time_from, excluded.time_from),
				time_to   = MAX(boots.time_to, excluded.time_to)
			`,
		boot.GUID,
		boot.TimeFrom.UnixMicro(),
		boot.TimeTo.UnixMicro(),
	)
	if err != nil {
		return fmt.Errorf("ERROR :: persisting boot %s :: %w", boot.GUID, err)
	}

	return tx.QueryRow(`
			SELECT id FROM boots WHERE guid = ?
		`, boot.GUID).Scan(&boot.ID)
}

func persistEvent(stmt *sql.Stmt, event Event) error {
	_, err := stmt.Exec(
		event.Provider,
		event.Timestamp.UnixMicro(),
		event.Host,
		event.Application.ID,
		event.Severity,
		event.Message,
		event.Boot.ID,
		event.PID,
		event.Cursor,
	)
	return err
}

func persistIngestionState(tx *sql.Tx, source string, cursor string) error {
	_, err := tx.Exec(`
			INSERT INTO ingestion_state (
				source,
				last_cursor,
				updated_at
			)
			VALUES (?, ?, ?)
			ON CONFLICT (source) DO UPDATE SET
				last_cursor = excluded.last_cursor,
				updated_at  = excluded.updated_at
		`, source, cursor, time.Now().UnixMicro())

	if err != nil {
		return err
	}

	return nil
}

func OpenDatabase(path string) (*sql.DB, error) {
	db, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, err
	}

	db.SetMaxOpenConns(1)

	if _, err := db.Exec("PRAGMA foreign_keys = ON"); err != nil {
		func() {
			_ = db.Close()
		}()
		return nil, err
	}

	if err := db.Ping(); err != nil {
		func() {
			_ = db.Close()
		}()
		return nil, err
	}

	return db, nil
}

// createSchemaIfNotExists - schemat identyczny jak w wersji linuxowej.
func createSchemaIfNotExists(db *sql.DB) error {
	_, err := db.Exec(`
			CREATE TABLE IF NOT EXISTS ingestion_state (
				source      TEXT PRIMARY KEY,
				last_cursor TEXT NOT NULL,
				updated_at  INTEGER NOT NULL
			);

		`)
	if err != nil {
		return err
	}

	_, err = db.Exec(`
			CREATE TABLE IF NOT EXISTS applications (
				id   INTEGER PRIMARY KEY,
				name TEXT NOT NULL UNIQUE
			);

		`)
	if err != nil {
		return err
	}

	_, err = db.Exec(`
			CREATE TABLE IF NOT EXISTS boots (
				id          INTEGER PRIMARY KEY,
				guid        TEXT NOT NULL UNIQUE,
				time_from   INTEGER,
				time_to     INTEGER
			);

		`)
	if err != nil {
		return err
	}

	_, err = db.Exec(`
			CREATE TABLE IF NOT EXISTS events (
				id             INTEGER PRIMARY KEY,
				provider       TEXT NOT NULL,
				timestamp      INTEGER NOT NULL,
				host           TEXT,
				application_id INTEGER,
				severity       INTEGER,
				message        TEXT,
				boot_id        INTEGER NOT NULL,
				pid            INTEGER NOT NULL,
				cursor         TEXT NOT NULL UNIQUE,

				FOREIGN KEY (application_id)
					REFERENCES applications(id),
				FOREIGN KEY (boot_id)
					REFERENCES boots(id)
			);
						
		`)
	if err != nil {
		return err
	}

	return nil
}

func ReadTableRows[T any](s *Store, query SQLQuery, decode func(*sql.Rows) (T, error)) ([]T, error) {
	queryString := fmt.Sprintf(`
			SELECT   %s
			FROM     %s
		`, query.Select, query.From)
	if query.Where != "" {
		queryString = fmt.Sprintf("%s WHERE %s", queryString, query.Where)
	}
	if query.OrderBy != "" {
		queryString = fmt.Sprintf("%s ORDER BY %s", queryString, query.OrderBy)
	}
	if query.Limit != "" {
		queryString = fmt.Sprintf("%s LIMIT %s", queryString, query.Limit)
	}

	rows, err := s.db.Query(queryString)
	if err != nil {
		return nil, err
	}
	defer func() {
		_ = rows.Close()
	}()

	var result []T
	for rows.Next() {
		value, err := decode(rows)
		if err != nil {
			return nil, err
		}

		result = append(result, value)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return result, nil
}

// ----------------------------------------------------------------------------- Windows Event Log API

// messageFormatter renderuje komunikaty zdarzeń (EvtFormatMessage) i cache'uje
// uchwyty metadanych providerów.
type messageFormatter struct {
	publishers map[string]uintptr
}

func newMessageFormatter() *messageFormatter {
	return &messageFormatter{publishers: make(map[string]uintptr)}
}

func (m *messageFormatter) Close() {
	for _, handle := range m.publishers {
		evtClose(handle)
	}
}

func (m *messageFormatter) publisher(name string) uintptr {
	if handle, ok := m.publishers[name]; ok {
		return handle
	}

	var handle uintptr
	if name != "" {
		if namePtr, err := windows.UTF16PtrFromString(name); err == nil {
			handle, _, _ = procEvtOpenPublisherMetadata.Call(0, uintptr(unsafe.Pointer(namePtr)), 0, 0, 0)
		}
	}
	m.publishers[name] = handle // 0 = brak metadanych, użyjemy surowych danych
	return handle
}

func (m *messageFormatter) render(channel string, handle uintptr) (WinEventRaw, error) {
	raw := WinEventRaw{Channel: channel}

	event, err := renderEvent(handle)
	if err != nil {
		return raw, err
	}
	raw.Event = event

	if meta := m.publisher(event.System.Provider.Name); meta != 0 {
		if message, err := evtFormatMessage(meta, handle, evtFormatMessageEvent); err == nil {
			raw.Message = message
		}
	}
	return raw, nil
}

func renderEvent(handle uintptr) (xmlEvent, error) {
	var event xmlEvent

	text, err := evtRenderXML(handle)
	if err != nil {
		return event, err
	}
	if err := xml.Unmarshal([]byte(text), &event); err != nil {
		return event, fmt.Errorf("ERROR :: parsing event XML :: %w", err)
	}
	return event, nil
}

func evtQuery(channel string, query string, flags uint32) (uintptr, error) {
	pathPtr, err := windows.UTF16PtrFromString(channel)
	if err != nil {
		return 0, err
	}
	queryPtr, err := windows.UTF16PtrFromString(query)
	if err != nil {
		return 0, err
	}

	handle, _, callErr := procEvtQuery.Call(
		0,
		uintptr(unsafe.Pointer(pathPtr)),
		uintptr(unsafe.Pointer(queryPtr)),
		uintptr(flags),
	)
	if handle == 0 {
		return 0, fmt.Errorf("ERROR :: EvtQuery(%q) :: %w", channel, callErr)
	}
	return handle, nil
}

// evtNext wypełnia handles kolejnymi zdarzeniami; zwraca 0, gdy nie ma już zdarzeń.
func evtNext(resultSet uintptr, handles []uintptr) (int, error) {
	var returned uint32

	ok, _, callErr := procEvtNext.Call(
		resultSet,
		uintptr(len(handles)),
		uintptr(unsafe.Pointer(&handles[0])),
		uintptr(evtInfinite),
		0,
		uintptr(unsafe.Pointer(&returned)),
	)
	if ok == 0 {
		if errors.Is(callErr, windows.ERROR_NO_MORE_ITEMS) {
			return 0, nil
		}
		return 0, fmt.Errorf("ERROR :: EvtNext :: %w", callErr)
	}
	return int(returned), nil
}

func evtRenderXML(event uintptr) (string, error) {
	buf := make([]uint16, 8192)

	for attempt := 0; attempt < 2; attempt++ {
		var used, properties uint32

		ok, _, callErr := procEvtRender.Call(
			0,
			event,
			evtRenderEventXml,
			uintptr(len(buf)*2), // rozmiar w bajtach
			uintptr(unsafe.Pointer(&buf[0])),
			uintptr(unsafe.Pointer(&used)),
			uintptr(unsafe.Pointer(&properties)),
		)
		if ok != 0 {
			return windows.UTF16ToString(buf), nil
		}
		if !errors.Is(callErr, windows.ERROR_INSUFFICIENT_BUFFER) {
			return "", fmt.Errorf("ERROR :: EvtRender :: %w", callErr)
		}
		buf = make([]uint16, int(used)/2+1)
	}
	return "", errors.New("ERROR :: EvtRender :: buffer too small")
}

func evtFormatMessage(publisher uintptr, event uintptr, messageFlag uint32) (string, error) {
	buf := make([]uint16, 2048)

	for attempt := 0; attempt < 2; attempt++ {
		var used uint32

		ok, _, callErr := procEvtFormatMessage.Call(
			publisher,
			event,
			0, // MessageId
			0, // ValueCount
			0, // Values
			uintptr(messageFlag),
			uintptr(len(buf)), // rozmiar w znakach
			uintptr(unsafe.Pointer(&buf[0])),
			uintptr(unsafe.Pointer(&used)),
		)
		if ok != 0 {
			return windows.UTF16ToString(buf), nil
		}
		if !errors.Is(callErr, windows.ERROR_INSUFFICIENT_BUFFER) {
			return "", callErr
		}
		buf = make([]uint16, int(used)+1)
	}
	return "", errors.New("ERROR :: EvtFormatMessage :: buffer too small")
}

func evtClose(handle uintptr) {
	if handle != 0 {
		_, _, _ = procEvtClose.Call(handle)
	}
}
