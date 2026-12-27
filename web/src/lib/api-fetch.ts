import { DOCUMENT_PROPS_ENDPOINT, type DocumentProps } from "./endpoints";

export const apiFetch = (path: string, init?: RequestInit) =>
	fetch(path, { credentials: "same-origin", ...init });

export const fetchDocumentProps = async () => {
	const response = await apiFetch(DOCUMENT_PROPS_ENDPOINT);
	if (!response.ok) {
		throw new Error(`${DOCUMENT_PROPS_ENDPOINT} failed: ${response.status}`);
	}
	return (await response.json()) as DocumentProps;
};
