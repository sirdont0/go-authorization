package repository

type Metadata struct {
	Namespace      string
	ResourceID     string
	OwnerSubjectID string
	TenantID       string
	Version        uint64
}

type ConfirmationView struct {
	OrderID  string `json:"order_id"`
	Title    string `json:"title"`
	Summary  string `json:"summary"`
	Status   string `json:"status"`
	ViewMode string `json:"view_mode"`
}

type Order struct {
	ID             string
	OwnerSubjectID string
	TenantID       string
	Title          string
	Summary        string
	Version        uint64
}

type Memory struct {
	orders map[string]Order
}

func NewMemory() *Memory {
	return &Memory{orders: map[string]Order{
		"order-a": {
			ID:             "order-a",
			OwnerSubjectID: "subject-a",
			TenantID:       "demo-tenant",
			Title:          "Учебное поручение A",
			Summary:        "Синтетическое поручение клиента A. Доступ только для владельца.",
			Version:        1,
		},
		"order-b": {
			ID:             "order-b",
			OwnerSubjectID: "subject-b",
			TenantID:       "demo-tenant",
			Title:          "Учебное поручение B",
			Summary:        "Синтетическое поручение клиента B. Доступ только для владельца.",
			Version:        1,
		},
	}}
}

func (m *Memory) LookupMetadata(resourceID string) (Metadata, bool) {
	order, ok := m.orders[resourceID]
	if !ok {
		return Metadata{}, false
	}
	return Metadata{
		Namespace:      "demo.orders",
		ResourceID:     order.ID,
		OwnerSubjectID: order.OwnerSubjectID,
		TenantID:       order.TenantID,
		Version:        order.Version,
	}, true
}

func (m *Memory) ReadConfirmation(resourceID, subjectID string, expectedVersion uint64) (ConfirmationView, bool) {
	order, ok := m.orders[resourceID]
	if !ok || order.OwnerSubjectID != subjectID || order.Version != expectedVersion {
		return ConfirmationView{}, false
	}
	return ConfirmationView{
		OrderID:  order.ID,
		Title:    order.Title,
		Summary:  order.Summary,
		Status:   "awaiting_review",
		ViewMode: "read_only",
	}, true
}
