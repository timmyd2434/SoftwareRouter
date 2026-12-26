import React from 'react';

const InfoTip = ({ text, label = 'More info' }) => (
    <span className="info-tip">
        <button
            type="button"
            className="info-tip-btn"
            aria-label={label}
        >
            i
        </button>
        <span className="info-tip-popover" role="tooltip">{text}</span>
    </span>
);

export default InfoTip;
