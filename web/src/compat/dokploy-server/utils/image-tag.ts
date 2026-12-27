export const VALID_IMAGE_TAG_REGEX = /^\w[\w.-]{0,127}$/;

export const withImageTag = (image: string, tag: string) =>
	`${image.replace(/@.*$/, "").replace(/:[^:/]*$/, "")}:${tag}`;
