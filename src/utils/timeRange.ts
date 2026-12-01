/** "2026-11-16T14:05" in local time: the format of datetime-local inputs and of the Statistics custom range. */
export const toLocalInput = (date: Date) => {
    const offset = date.getTimezoneOffset() * 60000;
    return new Date(date.getTime() - offset).toISOString().slice(0, 16);
};
